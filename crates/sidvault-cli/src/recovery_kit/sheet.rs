//! Disposition de la feuille du kit, en unités abstraites.
//!
//! Ce module est **pur** : il ne connaît ni Win32, ni GDI, ni pixel. Il rend
//! une liste d'éléments placés sur une page de
//! [`LARGEUR_UNITES`] × [`HAUTEUR_UNITES`] unités, dans le rapport d'une
//! feuille A4 portrait. C'est le dessinateur (`super::draw`) qui la met à
//! l'échelle, une fois pour l'écran et une fois pour l'imprimante : la même
//! disposition sert aux deux, donc ce qui s'affiche est exactement ce qui
//! s'imprime.
//!
//! Séparer ainsi la disposition du dessin a une raison de fond : cette partie
//! est celle qui peut se tromper de façon invisible — une ligne trop longue
//! qui sort de la page emporterait un morceau de la clé de récupération. Elle
//! est donc testable sans écran, et ses tests vérifient que rien ne dépasse.

use zeroize::Zeroizing;

/// Largeur de la page, en unités de disposition.
pub const LARGEUR_UNITES: f32 = 1000.0;
/// Hauteur de la page, en unités de disposition (rapport A4 : √2).
pub const HAUTEUR_UNITES: f32 = 1414.0;
/// Marge intérieure du cadre.
pub const MARGE: f32 = 64.0;

/// Style typographique d'un texte de la feuille.
///
/// # Choix des polices, et pourquoi
///
/// **`Cle` : Consolas.** C'est la seule ligne de la feuille qu'un humain devra
/// recopier caractère par caractère, et la seule où une confusion coûte
/// l'accès au coffre. Consolas est livrée avec Windows depuis Vista — donc
/// toujours présente, aucun repli à prévoir —, elle est à pas fixe (les huit
/// groupes s'alignent en colonnes, ce qui rend une omission visible), son zéro
/// est **barré** et son `1` porte un empattement de base qui le distingue du
/// `l` minuscule et de l'`I` majuscule. L'alphabet Base32 de
/// `sidvault_core::encode_recovery_key` exclut déjà `0`, `1`, `8`, `9` et les
/// minuscules : la police et l'encodage se protègent donc deux fois du même
/// risque, ce qui est voulu — l'un est une garantie de format, l'autre reste
/// vrai si un lecteur transcrit de mémoire.
///
/// **Le reste : Segoe UI.** Police d'interface de Windows, la même que la
/// fenêtre de déverrouillage de l'agent ; lisible en petit corps, ce qu'exige
/// un paragraphe d'instructions imprimé.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Style {
    /// Titre de la feuille.
    Titre,
    /// Intitulé de section, en gras.
    Section,
    /// Texte courant.
    Corps,
    /// Identifiant du coffre : à pas fixe, pour se comparer caractère à
    /// caractère avec un autre kit.
    Identifiant,
    /// La clé de récupération elle-même.
    Cle,
    /// Mention secondaire, en petit corps.
    Petit,
}

impl Style {
    /// Nom de la police, tel que Windows l'attend.
    pub fn police(self) -> &'static str {
        match self {
            Self::Cle | Self::Identifiant => "Consolas",
            _ => "Segoe UI",
        }
    }

    /// Hauteur du corps, en unités de disposition.
    pub fn taille(self) -> f32 {
        match self {
            Self::Titre => 36.0,
            Self::Section => 22.0,
            Self::Corps => 18.0,
            Self::Identifiant => 26.0,
            Self::Cle => 32.0,
            Self::Petit => 15.0,
        }
    }

    /// Le texte est-il en gras ?
    pub fn gras(self) -> bool {
        matches!(self, Self::Titre | Self::Section | Self::Cle)
    }

    /// Largeur maximale d'un caractère, en fraction du corps.
    ///
    /// **Mesurée sur un rendu réel, pas déduite d'une table de métriques.** La
    /// première version de cette feuille estimait l'avance de Consolas à
    /// 0,55 em d'après sa métrique nominale : la ligne de clé de récupération
    /// sortait du cadre à droite, et il a fallu une capture de la vraie fenêtre
    /// pour le voir — exactement le défaut invisible que ce module prétend
    /// interdire. GDI interprète une hauteur négative comme la hauteur des
    /// *caractères* et non celle du cadratin, ce qui agrandit tout d'environ un
    /// sixième ; les valeurs ci-dessous sont relevées sur la sortie mesurée,
    /// arrondies vers le haut.
    ///
    /// Ce n'est pas une mesure de texte — GDI seul sait mesurer exactement —
    /// mais une **borne supérieure**, qui suffit à ce dont on a besoin :
    /// refuser en test toute ligne qui pourrait dépasser.
    pub fn avance_max(self) -> f32 {
        match self {
            // Consolas est à pas fixe : cette valeur est exacte, pas
            // pessimiste.
            Self::Cle | Self::Identifiant => 0.66,
            // Segoe UI en gras, et en capitales dans les intitulés de section.
            Self::Titre | Self::Section => 0.62,
            // Segoe UI en corps de texte, mélange de casses.
            Self::Corps | Self::Petit => 0.52,
        }
    }
}

/// Un élément placé sur la feuille.
///
/// Les textes sont **empruntés** au kit, jamais recopiés : une copie de plus
/// de la clé de récupération serait un tampon de plus à effacer.
#[derive(Debug, Clone, Copy)]
pub enum Element<'a> {
    /// Texte, `(x, y)` étant le coin haut-gauche de sa boîte.
    Texte {
        /// Style typographique.
        style: Style,
        /// Abscisse, en unités.
        x: f32,
        /// Ordonnée du haut de la boîte, en unités.
        y: f32,
        /// Contenu.
        texte: &'a str,
    },
    /// Le code QR du fichier-clé, carré de côté `cote`.
    Qr {
        /// Abscisse du coin haut-gauche.
        x: f32,
        /// Ordonnée du coin haut-gauche.
        y: f32,
        /// Côté du symbole, en unités.
        cote: f32,
    },
    /// Trait horizontal fin.
    Filet {
        /// Abscisse de départ.
        x: f32,
        /// Ordonnée.
        y: f32,
        /// Longueur.
        largeur: f32,
    },
    /// Cadre rectangulaire vide, pour délimiter la feuille ou une zone.
    Cadre {
        /// Abscisse du coin haut-gauche.
        x: f32,
        /// Ordonnée du coin haut-gauche.
        y: f32,
        /// Largeur.
        largeur: f32,
        /// Hauteur.
        hauteur: f32,
    },
}

/// Instructions imprimées sur la feuille, par section.
///
/// Écrites pour être comprises par quelqu'un qui retrouve ce papier dans dix
/// ans sans se souvenir de ce qu'est SidVault. Elles disent ce que la feuille
/// est, ce qu'elle ouvre, qu'elle suffit à elle seule, et ce qui en découle sur
/// son rangement — et **ne promettent nulle part de réafficher cette clé**,
/// ce qui est impossible : le coffre n'en garde que de quoi la vérifier
/// (`docs/design.md` §4.2, §4.8).
pub const SECTIONS: &[(&str, &[&str])] = &[
    (
        "CE QUE VOUS TENEZ",
        &[
            "Le kit de récupération du coffre de mots de passe SidVault identifié en haut de page.",
            "La clé ci-dessus ouvre ce coffre À ELLE SEULE : ni mot de passe maître, ni fichier-clé.",
            "Le code QR reproduit le fichier-clé, exigé au premier accès depuis un autre ordinateur.",
            "Autrement dit : qui lit cette feuille peut lire tous les mots de passe du coffre.",
        ],
    ),
    (
        "OÙ LA RANGER, ET OÙ SURTOUT PAS",
        &[
            "Sur papier, hors ligne, sous clé : coffre-fort, tiroir fermant à clé, ou dépôt chez un",
            "proche de confiance — de préférence loin de l'ordinateur qui porte le coffre.",
            "Jamais de photo, de capture d'écran ni de scan : ni téléphone, ni service en ligne, ni",
            "dossier synchronisé, ni note dans un autre gestionnaire de mots de passe.",
            "Si quelqu'un d'autre a pu la lire, changez les mots de passe rangés dans le coffre.",
        ],
    ),
    (
        "À SAVOIR",
        &[
            "SidVault ne réaffichera jamais cette clé : le coffre ne garde que de quoi la vérifier.",
            "Ce papier en est l'unique exemplaire.",
            "La perdre ne perd pas le coffre tant que le mot de passe maître et le fichier-clé",
            "restent en votre possession : il faudra alors établir un nouveau kit.",
            "Perdre les trois perd le coffre définitivement. Personne, éditeur compris, ne peut le",
            "rouvrir : c'est le prix de l'absence de porte dérobée.",
        ],
    ),
];

/// Longueur maximale d'une ligne d'instruction, en caractères.
///
/// Segoe UI en corps 18 avance d'au plus 0,52 fois son corps
/// ([`Style::avance_max`]), soit 9,4 unités par caractère : 88 caractères
/// occupent 823 unités, pour une largeur utile de 824. Cette borne est
/// **vérifiée par un test**, pas par la relecture — une ligne trop longue est
/// tronquée à droite, donc c'est la fin des phrases qui disparaîtrait, sans que
/// rien ne le signale.
pub const LONGUEUR_MAX_LIGNE: usize = 88;

/// Lignes explicatives placées à droite du code QR.
const NOTE_QR: &[&str] = &[
    "Ce carré contient le fichier-clé du",
    "coffre, écrit en Base32 (lettres A–Z",
    "et chiffres 2–7).",
    "",
    "Il est demandé au premier accès au",
    "coffre depuis un autre ordinateur ou",
    "un autre compte Windows.",
];

/// Contenu textuel de la feuille, prêt à être placé.
///
/// Les champs secrets sont portés par `Zeroizing` ; l'identifiant de coffre et
/// la date n'en sont pas et n'en ont pas besoin.
pub struct Contenu {
    /// Identifiant du coffre, sous sa forme groupée abrégée.
    pub identifiant: String,
    /// Date d'établissement du kit, lisible par un humain.
    pub date: String,
    /// La clé de récupération, découpée en lignes de quatre groupes.
    pub lignes_de_cle: Zeroizing<Vec<String>>,
    /// Description technique du code QR, dont la taille du symbole n'est
    /// connue qu'après encodage. Champ possédé plutôt que constante : la
    /// disposition n'emprunte jamais à une chaîne temporaire.
    pub note_technique_qr: String,
}

/// Découpe la clé de récupération encodée en lignes de `par_ligne` groupes.
///
/// Deux raisons de ne pas la laisser sur une seule ligne. La première est
/// matérielle : les huit groupes d'un seul tenant, à un corps encore lisible de
/// loin, dépassent la largeur de la page. La seconde est humaine : deux lignes
/// de quatre groupes se recopient mieux — l'œil retrouve sa place, et une ligne
/// sautée se voit.
pub fn lignes_de_cle(encodee: &str, par_ligne: usize) -> Zeroizing<Vec<String>> {
    if par_ligne == 0 {
        // Ne peut pas arriver avec les appelants de ce crate ; rendre la clé
        // sur une seule ligne vaut mieux que diviser par zéro.
        return Zeroizing::new(vec![encodee.to_owned()]);
    }
    let groupes: Vec<&str> = encodee.split('-').collect();
    Zeroizing::new(
        groupes
            .chunks(par_ligne)
            .map(|c| c.join(" - "))
            .collect::<Vec<String>>(),
    )
}

/// Forme abrégée et groupée de l'identifiant de coffre.
///
/// Les huit premiers octets, en hexadécimal majuscule par groupes de quatre
/// caractères. Ce n'est pas un secret — l'identifiant est en clair dans
/// l'en-tête du fichier coffre (`docs/format-svault.md` §3) — et 64 bits
/// suffisent largement à distinguer deux kits sur une étagère, là où les 32
/// octets complets occuperaient trois lignes que personne ne comparerait.
pub fn identifiant_abrege(vault_id: &[u8; 32]) -> String {
    let hexa = data_encoding::HEXUPPER.encode(&vault_id[..8]);
    hexa.as_bytes()
        .chunks(4)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<String>>()
        .join("-")
}

/// Place tous les éléments de la feuille.
///
/// Les ordonnées sont écrites en clair plutôt que calculées par un moteur de
/// mise en page : la feuille a un seul format, connu, et un test vérifie qu'à
/// ces valeurs rien ne sort du cadre — ce qui vaut mieux qu'un algorithme de
/// pagination pour une page unique.
pub fn elements(contenu: &Contenu) -> Vec<Element<'_>> {
    let mut sortie = Vec::new();
    let gauche = MARGE + 24.0;
    let utile = LARGEUR_UNITES - 2.0 * gauche;

    sortie.push(Element::Cadre {
        x: MARGE,
        y: MARGE,
        largeur: LARGEUR_UNITES - 2.0 * MARGE,
        hauteur: HAUTEUR_UNITES - 2.0 * MARGE,
    });

    sortie.push(Element::Texte {
        style: Style::Titre,
        x: gauche,
        y: 100.0,
        texte: "SidVault — kit de récupération",
    });
    sortie.push(Element::Filet {
        x: gauche,
        y: 162.0,
        largeur: utile,
    });

    sortie.push(Element::Texte {
        style: Style::Corps,
        x: gauche,
        y: 188.0,
        texte: "Coffre",
    });
    sortie.push(Element::Texte {
        style: Style::Identifiant,
        x: gauche + 100.0,
        y: 183.0,
        texte: &contenu.identifiant,
    });
    sortie.push(Element::Texte {
        style: Style::Petit,
        x: gauche,
        y: 222.0,
        texte: &contenu.date,
    });

    sortie.push(Element::Texte {
        style: Style::Section,
        x: gauche,
        y: 274.0,
        texte: "CLÉ DE RÉCUPÉRATION",
    });
    sortie.push(Element::Texte {
        style: Style::Petit,
        x: gauche,
        y: 306.0,
        texte: "À recopier exactement. Les tirets et les espaces sont ignorés à la saisie.",
    });

    let mut y = 344.0;
    for ligne in contenu.lignes_de_cle.iter() {
        sortie.push(Element::Texte {
            style: Style::Cle,
            x: gauche,
            y,
            texte: ligne,
        });
        y += 48.0;
    }

    sortie.push(Element::Texte {
        style: Style::Petit,
        x: gauche,
        y: y + 6.0,
        texte: "Majuscules et chiffres 2 à 7 seulement : cette clé ne contient ni 0, ni 1, ni 8, ni 9.",
    });

    // Le code QR à gauche, son explication à droite : côte à côte, un lecteur
    // comprend d'un coup d'œil ce que le carré contient.
    sortie.push(Element::Texte {
        style: Style::Section,
        x: gauche,
        y: 490.0,
        texte: "FICHIER-CLÉ",
    });
    let qr_haut = 524.0;
    let qr_cote = 280.0;
    sortie.push(Element::Qr {
        x: gauche,
        y: qr_haut,
        cote: qr_cote,
    });

    let colonne = gauche + qr_cote + 40.0;
    for (i, ligne) in NOTE_QR.iter().enumerate() {
        if ligne.is_empty() {
            continue;
        }
        sortie.push(Element::Texte {
            style: Style::Corps,
            x: colonne,
            y: qr_haut + 4.0 + 28.0 * i as f32,
            texte: ligne,
        });
    }
    sortie.push(Element::Texte {
        style: Style::Petit,
        x: colonne,
        y: qr_haut + 12.0 + 28.0 * NOTE_QR.len() as f32,
        texte: &contenu.note_technique_qr,
    });

    let mut y = 850.0;
    for (titre, lignes) in SECTIONS {
        sortie.push(Element::Texte {
            style: Style::Section,
            x: gauche,
            y,
            texte: titre,
        });
        y += 30.0;
        for ligne in *lignes {
            sortie.push(Element::Texte {
                style: Style::Corps,
                x: gauche,
                y,
                texte: ligne,
            });
            y += 22.0;
        }
        y += 12.0;
    }

    sortie
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contenu_de_test() -> Contenu {
        Contenu {
            identifiant: identifiant_abrege(&[0xAB; 32]),
            date: "Kit établi le 2026-08-17 (UTC)".to_owned(),
            lignes_de_cle: lignes_de_cle(
                "AAAAAAA-BBBBBBB-CCCCCCC-DDDDDDD-EEEEEEE-FFFFFFF-GGGGGGG-HHHHHHH",
                4,
            ),
            note_technique_qr: "Symbole de 33 modules de côté, correction d'erreur 25 %."
                .to_owned(),
        }
    }

    #[test]
    fn la_cle_se_decoupe_en_deux_lignes_de_quatre_groupes() {
        let lignes = lignes_de_cle(
            "AAAAAAA-BBBBBBB-CCCCCCC-DDDDDDD-EEEEEEE-FFFFFFF-GGGGGGG-HHHHHHH",
            4,
        );
        assert_eq!(lignes.len(), 2);
        assert_eq!(lignes[0], "AAAAAAA - BBBBBBB - CCCCCCC - DDDDDDD");
        assert_eq!(lignes[1], "EEEEEEE - FFFFFFF - GGGGGGG - HHHHHHH");
    }

    #[test]
    fn le_decoupage_conserve_tous_les_caracteres_de_la_cle() {
        let encodee = "AAAAAAA-BBBBBBB-CCCCCCC-DDDDDDD-EEEEEEE-FFFFFFF-GGGGGGG-HHHHHHH";
        let recompose: String = lignes_de_cle(encodee, 4)
            .join("-")
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect();
        let attendu: String = encodee
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect();
        assert_eq!(recompose, attendu);
    }

    #[test]
    fn un_decoupage_par_zero_ne_divise_jamais_par_zero() {
        let lignes = lignes_de_cle("AAAAAAA-BBBBBBB", 0);
        assert_eq!(lignes.len(), 1);
    }

    #[test]
    fn l_identifiant_abrege_est_groupe_et_ne_montre_que_huit_octets() {
        let mut id = [0u8; 32];
        for (i, o) in id.iter_mut().enumerate() {
            *o = i as u8;
        }
        assert_eq!(identifiant_abrege(&id), "0001-0203-0405-0607");
    }

    #[test]
    fn aucun_element_ne_sort_de_la_page() {
        let contenu = contenu_de_test();
        for element in elements(&contenu) {
            match element {
                Element::Texte { x, y, style, texte } => {
                    assert!(x >= MARGE, "texte trop à gauche : {texte}");
                    assert!(
                        y + style.taille() <= HAUTEUR_UNITES - MARGE,
                        "texte sous le bas de page : {texte}"
                    );
                }
                Element::Qr { x, y, cote } => {
                    assert!(x >= MARGE && x + cote <= LARGEUR_UNITES - MARGE);
                    assert!(y >= MARGE && y + cote <= HAUTEUR_UNITES - MARGE);
                }
                Element::Filet { x, largeur, .. } => {
                    assert!(x + largeur <= LARGEUR_UNITES - MARGE);
                }
                Element::Cadre {
                    x,
                    y,
                    largeur,
                    hauteur,
                } => {
                    assert!(x + largeur <= LARGEUR_UNITES);
                    assert!(y + hauteur <= HAUTEUR_UNITES);
                }
            }
        }
    }

    /// Aucun texte ne peut sortir du cadre par la droite.
    ///
    /// C'est le test qui manquait : celui sur les seules ordonnées laissait
    /// passer une ligne de clé de récupération trop large, qui se faisait
    /// tronquer à l'affichage comme à l'impression — un kit dont la clé est
    /// amputée est un kit inutilisable, et rien dans le programme ne l'aurait
    /// signalé.
    #[test]
    fn aucun_texte_ne_depasse_le_bord_droit_du_cadre() {
        let contenu = contenu_de_test();
        let bord = LARGEUR_UNITES - MARGE;
        for element in elements(&contenu) {
            if let Element::Texte {
                style, x, texte, ..
            } = element
            {
                let largeur = texte.chars().count() as f32 * style.taille() * style.avance_max();
                assert!(
                    x + largeur <= bord,
                    "« {texte} » atteint {:.0} unités, pour un bord à {bord:.0}",
                    x + largeur
                );
            }
        }
    }

    #[test]
    fn aucune_ligne_d_instruction_ne_depasse_la_largeur_utile() {
        for (titre, lignes) in SECTIONS {
            assert!(
                titre.chars().count() <= LONGUEUR_MAX_LIGNE,
                "titre trop long : {titre}"
            );
            for ligne in *lignes {
                assert!(
                    ligne.chars().count() <= LONGUEUR_MAX_LIGNE,
                    "ligne de {} caractères : {ligne}",
                    ligne.chars().count()
                );
            }
        }
        for element in elements(&contenu_de_test()) {
            if let Element::Texte { style, texte, .. } = element {
                if style == Style::Corps || style == Style::Petit {
                    assert!(
                        texte.chars().count() <= LONGUEUR_MAX_LIGNE + 8,
                        "texte trop long ({} caractères) : {texte}",
                        texte.chars().count()
                    );
                }
            }
        }
    }

    #[test]
    fn la_feuille_porte_la_cle_l_identifiant_et_le_code_qr() {
        let contenu = contenu_de_test();
        let elements = elements(&contenu);
        assert!(elements.iter().any(|e| matches!(e, Element::Qr { .. })));
        assert!(elements
            .iter()
            .any(|e| matches!(e, Element::Texte { texte, .. } if texte.contains("AAAAAAA"))));
        assert!(elements
            .iter()
            .any(|e| matches!(e, Element::Texte { texte, .. } if *texte == contenu.identifiant)));
    }

    #[test]
    fn aucune_instruction_ne_promet_de_reafficher_la_cle() {
        // Le contraire serait un mensonge structurel : la clé n'est pas
        // conservée par le coffre (`docs/design.md` §4.2).
        for (_, lignes) in SECTIONS {
            for ligne in *lignes {
                let bas = ligne.to_lowercase();
                assert!(
                    !bas.contains("réafficher") || bas.contains("ne réaffichera jamais"),
                    "promesse de réaffichage : {ligne}"
                );
                assert!(
                    !bas.contains("réimprimer"),
                    "promesse d'impression : {ligne}"
                );
            }
        }
    }

    #[test]
    fn les_polices_sont_celles_annoncees() {
        assert_eq!(Style::Cle.police(), "Consolas");
        assert_eq!(Style::Identifiant.police(), "Consolas");
        assert_eq!(Style::Corps.police(), "Segoe UI");
        assert!(Style::Cle.gras());
        assert!(!Style::Corps.gras());
    }
}
