//! Écran d'ajout d'un portefeuille crypto — second temps du flux
//! `sidvault add-wallet --fenetre`, après [`super::ouverture`].
//!
//! # Ce que cet écran fait
//!
//! Exactement ce que fait `run_add_wallet` en mode terminal, avec des
//! contrôles natifs à la place des invites : un titre (obligatoire), une
//! adresse publique (facultative), une note (facultative) ; puis, l'entrée
//! une fois créée et le coffre réécrit, la proposition d'enregistrer la
//! phrase mnémonique. Aucune logique n'est réimplémentée ici :
//! [`crate::commands::wallet::add_wallet`] assemble l'entrée,
//! [`crate::vault_ops::save`] réécrit le coffre,
//! [`sidvault_core::wallet_seed::WalletSeed::parse`] valide la phrase, et
//! [`crate::vault_ops::save_wallet_seeds`] la scelle dans son fichier séparé.
//!
//! # Une seule fenêtre, deux états — et pourquoi
//!
//! Le formulaire et la saisie de la graine sont deux **états** de la même
//! fenêtre, pas deux fenêtres successives. Deux raisons :
//!
//! 1. La graine n'est proposée qu'**après** la création réussie de l'entrée,
//!    parce qu'elle est indexée par l'identifiant que cette création vient
//!    d'attribuer. Un second `CreateWindowExW` n'apporterait rien à ce
//!    séquencement qu'un basculement de contrôles n'apporte déjà.
//! 2. [`super::ouverture::afficher`] est bâtie autour d'une fenêtre unique,
//!    d'une seule boucle de messages et d'un `Etat` unique atteint par
//!    `GWLP_USERDATA` ; une seconde fenêtre demanderait une seconde boucle
//!    imbriquée, ou un second appel bloquant depuis un `WNDPROC` — deux
//!    complications que rien ici ne justifie.
//!
//! Le basculement est un simple `ShowWindow` sur deux groupes de contrôles,
//! tous créés au démarrage : aucune création de contrôle ne se produit donc
//! pendant le traitement d'un message.
//!
//! # Traitement de la phrase mnémonique
//!
//! Le champ de saisie porte `ES_PASSWORD` : la phrase n'est jamais visible.
//! Elle est lue dans un tampon `Zeroizing`, découpée en mots, remise à
//! [`sidvault_core::wallet_seed::WalletSeed`] — qui est `ZeroizeOnDrop` — et
//! le champ est vidé dès l'enregistrement réussi. **Aucun message d'état,
//! aucun titre de fenêtre, aucune erreur rendue à l'appelant ne recopie un
//! mot de la phrase** : les messages sont des constantes, jamais des formats.
//!
//! Deux limites connues, les mêmes que dans [`super::ouverture`] : le tampon
//! interne du contrôle `EDIT` appartient à `user32` et rien ne permet de
//! l'effacer soi-même (`EM_SETLIMITTEXT` en borne au moins la taille), et les
//! `String` de mots refusés par `parse` sont libérées sans être écrasées —
//! exactement comme sur le chemin terminal (`enregistrer_la_graine`).
//!
//! # Un refus ne referme pas la fenêtre
//!
//! Titre vide, phrase mal saisie : la fenêtre reste ouverte, le verdict
//! s'affiche dans l'étiquette d'état, l'utilisateur corrige. Seuls
//! l'enregistrement réussi de la graine, l'abandon (bouton, Échap, Alt+F4) et
//! un vrai échec d'écriture ferment la fenêtre.
//!
//! Une phrase refusée n'efface **pas** le champ, contrairement au mot de
//! passe de [`super::ouverture`] : retaper un mot de passe coûte quelques
//! secondes, retaper vingt-quatre mots pour une faute de frappe sur l'un
//! d'eux ferait abandonner l'enregistrement — c'est-à-dire le résultat que
//! cet écran existe pour éviter.

use std::ptr;
use std::sync::OnceLock;

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{DeleteObject, UpdateWindow, HGDIOBJ};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Controls::EM_SETLIMITTEXT;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, SetFocus};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AdjustWindowRect, CreateWindowExW, DefWindowProcW, DestroyWindow, GetSystemMetrics,
    GetWindowLongPtrW, PostQuitMessage, SendMessageW, SetWindowLongPtrW, CW_USEDEFAULT,
    ES_AUTOHSCROLL, ES_LEFT, ES_PASSWORD, GWLP_USERDATA, IDCANCEL, IDOK, SM_CXSCREEN, SM_CYSCREEN,
    WM_CLOSE, WM_COMMAND, WM_DESTROY, WM_SETFOCUS, WS_BORDER, WS_CAPTION, WS_OVERLAPPED,
    WS_SYSMENU, WS_TABSTOP,
};
use zeroize::Zeroizing;

use sidvault_core::model::EntryId;
use sidvault_core::rng::OsRng;
use sidvault_core::wallet_seed::WalletSeed;
use sidvault_core::UnlockedVault;

use crate::commands;
use crate::entry_input::WalletFields;
use crate::errors::CliError;
use crate::paths::VaultPaths;
use crate::time_fmt;
use crate::vault_ops;

use super::win32::{
    amener_au_premier_plan, appliquer_police, case_est_cochee, cocher, creer_case_a_cocher,
    creer_controle, creer_etiquette, definir_texte, ligne, lire_texte, montrer, police_systeme,
    pomper_les_messages, to_wide_null, Place, LARGEUR_CLIENT, MARGE,
};

/// Nom de classe de fenêtre, propre à cet écran. Distinct de celui de
/// l'écran d'ouverture (`SidVaultFenetrePortefeuilleOuverture`), de celui de
/// l'écran de révélation (`SidVaultFenetrePortefeuilleRevelation`), de celui
/// de l'écran de vérification (`SidVaultFenetrePortefeuilleVerification`),
/// des deux que ce binaire enregistre déjà
/// (`SidVaultFenetreKitRecuperation`, `SidVaultFenetreExportTotp`) et de
/// celui de l'agent
/// (`SidVaultFenetreDeverrouillage`) : deux `RegisterClassW` du même nom dans
/// un même processus, le second échoue et la fenêtre ne s'affiche jamais.
const CLASSE: &str = "SidVaultFenetrePortefeuilleAjout";

/// Titre de la fenêtre. Constante : un titre est lisible par tout le monde
/// dans la barre des tâches et par `EnumWindows` — ni le titre du
/// portefeuille saisi, ni a fortiori un mot de la phrase, n'y entrent jamais.
const TITRE: &str = "SidVault — ajouter un portefeuille";

/// Identifiants des contrôles. `IDOK` et `IDCANCEL` (1 et 2) restent ceux des
/// deux boutons, dont le libellé change d'un état à l'autre mais dont le rôle
/// — valider, abandonner — ne change pas.
const ID_CHAMP_TITRE: usize = 101;
const ID_CHAMP_ADRESSE: usize = 102;
const ID_CHAMP_NOTE: usize = 103;
const ID_CHAMP_GRAINE: usize = 104;
/// Identifiant de la case qui contourne la somme de contrôle — voir
/// [`ETIQUETTE_CASE_SANS_CONTROLE`].
const ID_CASE_SANS_CONTROLE: usize = 105;

/// Bornes de saisie. Généreuses pour un titre et une adresse ; au-delà, c'est
/// un collage accidentel, pas une saisie. La borne de la phrase couvre
/// largement 24 mots BIP-39 (le plus long fait 8 caractères).
const MAX_TITRE: usize = 256;
const MAX_ADRESSE: usize = 256;
const MAX_NOTE: usize = 1_024;
/// `pub(crate)` : [`super::revelation`] borne son propre champ de phrase à la
/// même valeur — voir [`ETIQUETTE_GRAINE`] pour la raison de ce partage.
pub(crate) const MAX_GRAINE: usize = 1_024;

/// Hauteur de la zone client, en pixels. La marge et la largeur sont celles
/// des trois écrans : voir [`super::win32::MARGE`]. Portée à 334 (au lieu de
/// 306) pour loger la case « sans contrôle » sans resserrer aucune des lignes
/// qui la suivent.
const HAUTEUR_CLIENT: i32 = 334;

/// Libellés des deux boutons, selon l'état affiché.
const BOUTON_CREER: &str = "Enregistrer";
const BOUTON_ANNULER: &str = "Annuler";
const BOUTON_GRAINE: &str = "Enregistrer la phrase";
const BOUTON_TERMINER: &str = "Terminer sans graine";

/// Messages d'état : des constantes, jamais un format. Aucun ne porte de
/// secret, aucun ne recopie une valeur saisie — ni un mot de la phrase, ni
/// même le titre du portefeuille, qu'il serait inutile de réafficher à qui
/// vient de le taper et qui regarde son écran.
const ETAT_TITRE_VIDE: &str = "Le titre est obligatoire : donnez-en un pour enregistrer.";
const ETAT_CREATION: &str = "Enregistrement en cours…";
const ETAT_CREE: &str = "Portefeuille enregistré. La phrase mnémonique est facultative : \
                         saisissez-la maintenant, ou terminez sans elle.";
const ETAT_GRAINE_VIDE: &str = "Saisissez la phrase, ou terminez sans elle.";
/// Trois refus distincts, jamais un message générique : la longueur, le mot
/// hors liste, la somme de contrôle. `pub(crate)`, comme [`ETIQUETTE_GRAINE`] :
/// partagés avec [`super::revelation`], qui valide la même phrase par le
/// même choix entre [`WalletSeed::parse`] et
/// [`WalletSeed::parse_sans_controle`] — jamais un troisième format.
pub(crate) const ETAT_GRAINE_LONGUEUR: &str = "Phrase refusée : il faut 12, 15, 18, 21 ou 24 mots.";
pub(crate) const ETAT_GRAINE_MOT_INCONNU: &str =
    "Phrase refusée : un des mots n'appartient pas à la liste BIP-39.";
/// Nomme la case plutôt que de la pointer (« ci-dessus »/« ci-dessous ») :
/// une direction serait juste aujourd'hui et redeviendrait fausse au
/// prochain déplacement d'un contrôle — dans `ajout.rs` la case est
/// au-dessus de cette étiquette de statut, dans `revelation.rs` aussi, mais
/// rien ne garantit que ça reste vrai. Le libellé cité doit rester
/// **identique** à [`ETIQUETTE_CASE_SANS_CONTROLE`] : le test
/// `le_message_de_controle_nomme_la_case_sans_la_pointer` l'épingle.
pub(crate) const ETAT_GRAINE_CONTROLE: &str =
    "Phrase refusée : somme de contrôle BIP-39 invalide — presque toujours une faute de \
     recopie. Si ce portefeuille n'est pas BIP-39 (Electrum), cochez la case « Enregistrer \
     sans vérifier la somme de contrôle ».";
/// Libellé de la case elle-même. `pub(crate)` pour la même raison.
pub(crate) const ETIQUETTE_CASE_SANS_CONTROLE: &str =
    "Enregistrer sans vérifier la somme de contrôle";
/// `pub(crate)` : voir [`ETIQUETTE_GRAINE`].
pub(crate) const ETAT_GRAINE_EN_COURS: &str = "Enregistrement de la phrase…";

/// Avertissement affiché dès qu'une entrée a été créée, et jusqu'à la
/// fermeture de la fenêtre.
///
/// **Pourquoi il est nécessaire.** Cette fenêtre écrit le fichier coffre en
/// mode direct (`crate::vault_ops::save`), comme le font déjà
/// `sidvault change-mot-de-passe` ou `sidvault import`. Un agent résident qui
/// tourne avec le même coffre ouvert détient sa propre copie en mémoire, lue
/// à son démarrage : sa prochaine écriture — la moindre modification d'entrée
/// — resérialiserait cette copie périmée par-dessus le fichier, faisant
/// disparaître l'entrée qui vient d'être créée. La phrase mnémonique, elle,
/// survivrait dans son fichier séparé, scellée et désignée par un
/// identifiant que plus aucune entrée ne porte.
///
/// **Pourquoi un avertissement, et pas un verrou.** C'est exactement la
/// réponse que le reste du programme donne à cette même classe de risque
/// (`crates/sidvault-cli/src/bin/sidvault.rs`), avec les mêmes mots : le
/// protocole n'a pas de message pour faire relire son fichier à l'agent, et
/// en inventer un ici déborderait de ce que cet écran recouvre.
const ETAT_AGENT_A_REDEMARRER: &str =
    "Si un agent SidVault tourne, il détient encore l'ancien état du coffre : redémarrez-le pour \
     qu'il relise le fichier.";

/// Vocabulaire de la saisie d'une phrase mnémonique, **partagé** par les trois
/// écrans qui en demandent une : celui-ci, [`super::revelation`] — qui propose
/// la même saisie quand aucune graine n'est encore enregistrée pour l'entrée
/// consultée — et [`super::verification`], qui demande la phrase à comparer.
///
/// Ce qui est mis en commun ici est le **contenu** — ce que la fenêtre dit du
/// format attendu, de ce qu'un refus signifie, de l'endroit où la phrase
/// finit —, pas la disposition : chaque écran place ses contrôles lui-même,
/// comme [`super::ouverture`] et ce module le font déjà chacun de leur côté.
/// La raison est étroite et vérifiable : des écrans qui valident la même chose
/// par le même `WalletSeed::parse` ne doivent pas décrire des formats
/// différents, sans quoi l'un d'eux finirait par mentir.
///
/// Les cinq longueurs annoncées ici sont **exactement** celles que
/// [`ETAT_GRAINE_LONGUEUR`] cite en cas de refus. Annoncer moins que ce que
/// la validation accepte est le mensonge que ce partage existe pour éviter :
/// une phrase de 18 mots serait crue impossible à enregistrer.
pub(crate) const ETIQUETTE_GRAINE: &str =
    "Phrase mnémonique (12, 15, 18, 21 ou 24 mots séparés par des espaces)";
/// `pub(crate)` : voir [`ETIQUETTE_GRAINE`].
pub(crate) const ETIQUETTE_AVERTISSEMENT_GRAINE: &str =
    "La saisie reste masquée. La phrase est scellée dans un fichier distinct du coffre, \
     que ni l'agent ni sidvault-ui ne savent lire.";

/// État affiché par la fenêtre.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Etape {
    /// Titre, adresse, note — avant toute création.
    Formulaire,
    /// Saisie facultative de la phrase, l'entrée étant déjà créée.
    Graine,
}

/// État d'une fenêtre ouverte, atteint par le `WNDPROC` via `GWLP_USERDATA`.
///
/// **Jamais emprunté durablement**, pour la même raison que dans
/// [`super::ouverture`] : `UpdateWindow` et `SendMessageW` réentrent dans le
/// `WNDPROC`, et un `&mut` vivant pendant ces appels serait un alias mutable.
struct Etat {
    champ_titre: HWND,
    champ_adresse: HWND,
    champ_note: HWND,
    champ_graine: HWND,
    /// Case « sans vérifier la somme de contrôle », lue au moment de la
    /// validation par [`case_est_cochee`] — c'est elle qui décide, jamais un
    /// indicateur séparé.
    case_sans_controle: HWND,
    /// Contrôles visibles à l'étape [`Etape::Formulaire`] seulement.
    groupe_formulaire: [HWND; 6],
    /// Contrôles visibles à l'étape [`Etape::Graine`] seulement — c'est-à-dire
    /// une fois l'entrée créée et le coffre réécrit. L'avertissement sur
    /// l'agent résident ([`ETAT_AGENT_A_REDEMARRER`]) en fait partie : il ne
    /// doit apparaître qu'après une écriture réelle, et rester visible
    /// jusqu'à la fermeture de la fenêtre.
    groupe_graine: [HWND; 5],
    etiquette_statut: HWND,
    bouton_ok: HWND,
    bouton_annuler: HWND,
    /// Copie possédée plutôt qu'un emprunt : `Etat` transite par un pointeur
    /// brut, et une durée de vie ne survit pas à ce voyage. Ce ne sont que
    /// des chemins de fichier, jamais un secret.
    paths: VaultPaths,
    /// Coffre déjà ouvert par [`super::ouverture::afficher`], atteint par
    /// pointeur brut pour la même raison. Le pointeur vient du `&mut` reçu
    /// par [`afficher`], qui **bloque** jusqu'à la destruction de la fenêtre :
    /// l'emprunt d'origine vit donc plus longtemps que le dernier message
    /// susceptible de lire ce pointeur.
    coffre: *mut UnlockedVault,
    etape: Etape,
    /// Identifiant de l'entrée créée, `None` tant qu'aucune ne l'a été.
    id: Option<EntryId>,
    /// Vrai dès qu'une entrée a été créée **et** écrite sur le disque.
    cree: bool,
    /// Vrai échec d'écriture, rendu tel quel à l'appelant. Jamais un refus de
    /// saisie, qui laisse la fenêtre ouverte.
    erreur: Option<CliError>,
}

fn register_class() -> bool {
    static ENREGISTREE: OnceLock<bool> = OnceLock::new();
    *ENREGISTREE.get_or_init(|| super::win32::enregistrer_classe(CLASSE, Some(wnd_proc)))
}

/// Champ de saisie d'une ligne. `masque` ajoute `ES_PASSWORD`.
fn creer_champ(parent: HWND, y: i32, id: usize, masque: bool, borne: usize) -> HWND {
    let mut style = ES_LEFT | ES_AUTOHSCROLL;
    if masque {
        style |= ES_PASSWORD;
    }
    let champ = creer_controle(
        parent,
        "EDIT",
        "",
        WS_BORDER | WS_TABSTOP | style as u32,
        ligne(y, 24),
        id,
    );
    if !champ.is_null() {
        // SAFETY: `champ` vient d'être créé et est une fenêtre valide ;
        // `EM_SETLIMITTEXT` borne la longueur acceptée sans toucher au
        // contenu.
        unsafe {
            SendMessageW(champ, EM_SETLIMITTEXT, borne as WPARAM, 0);
        }
    }
    champ
}

/// Lit un champ **non secret** (titre, adresse, note) en `String`.
fn lire_champ_ordinaire(controle: HWND) -> String {
    String::from_utf16_lossy(&lire_texte(controle))
}

/// Vrai si le titre saisi est utilisable — c'est-à-dire non vide une fois les
/// espaces de bord retirés, exactement le critère de
/// `entry_input::assemble_wallet`, qui rendrait sinon `CliError::EmptyTitle`.
/// Cette fenêtre contrôle la saisie en amont : cette erreur ne peut donc pas
/// s'y produire.
fn titre_utilisable(brut: &str) -> bool {
    !brut.trim().is_empty()
}

/// Découpe une phrase saisie en mots, comme le fait `enregistrer_la_graine`
/// sur le chemin terminal : séparation sur les espaces (quels qu'ils soient,
/// y compris multiples) et passage en minuscules, `WalletSeed::parse`
/// n'admettant aucune correction automatique.
///
/// `pub(crate)` : [`super::revelation`] découpe la sienne exactement pareil —
/// c'est la même saisie, remise au même validateur (voir
/// [`ETIQUETTE_GRAINE`]).
pub(crate) fn mots_de_la_phrase(phrase: &str) -> Vec<String> {
    phrase
        .split_whitespace()
        .map(|mot| mot.to_lowercase())
        .collect()
}

/// Affiche l'écran d'ajout et **bloque** jusqu'à sa fermeture.
///
/// - `Ok(true)` : une entrée de portefeuille a été créée et le coffre
///   réécrit — que la phrase mnémonique ait été enregistrée ensuite ou non,
///   les deux étant des issues normales (une entrée peut exister sans
///   graine, et `sidvault reveal-wallet-seed` sait en ajouter une plus tard).
/// - `Ok(false)` : l'utilisateur a renoncé avant d'avoir rien créé (bouton
///   Annuler, Échap, Alt+F4, croix). Ce n'est pas une erreur.
/// - `Err(_)` : soit aucune fenêtre n'a pu être affichée, soit une écriture
///   sur le disque a échoué. Jamais un titre vide ni une phrase refusée, qui
///   laissent la fenêtre ouverte pour une correction.
///
/// `sans_controle` ne fait qu'une chose : pré-cocher la case qui contourne la
/// somme de contrôle. C'est elle, une fois affichée, qui décide — jamais cet
/// argument directement, qui ne fait qu'en fixer l'état initial.
pub fn afficher(
    vault: &mut UnlockedVault,
    paths: &VaultPaths,
    sans_controle: bool,
) -> Result<bool, CliError> {
    if !register_class() {
        return Err(CliError::Io(
            "impossible d'enregistrer la classe de la fenêtre d'ajout de portefeuille".to_owned(),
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
            "impossible de créer la fenêtre d'ajout de portefeuille".to_owned(),
        ));
    }

    let police = police_systeme();

    // Les contrôles sont créés **après** `CreateWindowExW` plutôt que dans un
    // `WM_CREATE` : le `WNDPROC` n'a alors jamais à traiter de message avant
    // que son état ne soit installé.
    let etiquette_intro = creer_etiquette(
        fenetre,
        "Fenêtre native de SidVault : ce que vous saisissez ici ne quitte pas ce processus.",
        14,
        32,
    );

    // Étape 1 — le formulaire.
    let etiquette_titre = creer_etiquette(fenetre, "Titre (obligatoire)", 52, 18);
    let champ_titre = creer_champ(fenetre, 72, ID_CHAMP_TITRE, false, MAX_TITRE);
    let etiquette_adresse = creer_etiquette(
        fenetre,
        "Adresse publique (facultative — ce n'est pas un secret)",
        104,
        18,
    );
    let champ_adresse = creer_champ(fenetre, 124, ID_CHAMP_ADRESSE, false, MAX_ADRESSE);
    let etiquette_note = creer_etiquette(fenetre, "Note (facultative)", 156, 18);
    let champ_note = creer_champ(fenetre, 176, ID_CHAMP_NOTE, false, MAX_NOTE);

    // Étape 2 — la phrase mnémonique, créée masquée.
    let etiquette_graine = creer_etiquette(fenetre, ETIQUETTE_GRAINE, 52, 18);
    let champ_graine = creer_champ(fenetre, 72, ID_CHAMP_GRAINE, true, MAX_GRAINE);
    let case_sans_controle = creer_case_a_cocher(
        fenetre,
        ETIQUETTE_CASE_SANS_CONTROLE,
        104,
        ID_CASE_SANS_CONTROLE,
    );
    // Coche la case dès la création si `--sans-controle` accompagnait
    // `--fenetre` : voir la documentation de `afficher` — c'est la case qui
    // décide ensuite, pas ce paramètre.
    cocher(case_sans_controle, sans_controle);
    let etiquette_avertissement = creer_etiquette(fenetre, ETIQUETTE_AVERTISSEMENT_GRAINE, 132, 48);
    // Entre l'avertissement sur la phrase (132–180) et l'étiquette d'état
    // (240) : l'avertissement sur l'agent résident occupe cet intervalle, et
    // reste lisible pendant toute la saisie de la phrase — c'est-à-dire
    // jusqu'à la fermeture de la fenêtre, quelle qu'en soit l'issue.
    let etiquette_agent = creer_etiquette(fenetre, ETAT_AGENT_A_REDEMARRER, 188, 44);

    let etiquette_statut = creer_etiquette(fenetre, "", 240, 44);
    let bouton_ok = creer_controle(
        fenetre,
        "BUTTON",
        BOUTON_CREER,
        WS_TABSTOP,
        Place {
            x: LARGEUR_CLIENT - MARGE - 160,
            y: 294,
            largeur: 160,
            hauteur: 28,
        },
        IDOK as usize,
    );
    let bouton_annuler = creer_controle(
        fenetre,
        "BUTTON",
        BOUTON_ANNULER,
        WS_TABSTOP,
        Place {
            x: LARGEUR_CLIENT - MARGE - 160 - 8 - 160,
            y: 294,
            largeur: 160,
            hauteur: 28,
        },
        IDCANCEL as usize,
    );

    let groupe_formulaire = [
        etiquette_titre,
        champ_titre,
        etiquette_adresse,
        champ_adresse,
        etiquette_note,
        champ_note,
    ];
    let groupe_graine = [
        etiquette_graine,
        champ_graine,
        case_sans_controle,
        etiquette_avertissement,
        etiquette_agent,
    ];

    for controle in groupe_formulaire.iter().chain(groupe_graine.iter()).chain([
        &etiquette_intro,
        &etiquette_statut,
        &bouton_ok,
        &bouton_annuler,
    ]) {
        if !controle.is_null() {
            appliquer_police(*controle, police);
        }
    }
    montrer(&groupe_graine, false);

    let mut etat = Box::new(Etat {
        champ_titre,
        champ_adresse,
        champ_note,
        champ_graine,
        case_sans_controle,
        groupe_formulaire,
        groupe_graine,
        etiquette_statut,
        bouton_ok,
        bouton_annuler,
        paths: paths.clone(),
        coffre: vault as *mut UnlockedVault,
        etape: Etape::Formulaire,
        id: None,
        // Par défaut : une fenêtre fermée sans rien faire est une annulation.
        cree: false,
        erreur: None,
    });
    let etat_ptr: *mut Etat = &mut *etat;
    // SAFETY: `fenetre` est valide, et `etat` vit jusqu'à la fin de cette
    // fonction — c'est-à-dire après la destruction de la fenêtre, donc après
    // le dernier message susceptible de lire ce pointeur.
    unsafe {
        SetWindowLongPtrW(fenetre, GWLP_USERDATA, etat_ptr as isize);
    }

    amener_au_premier_plan(fenetre, champ_titre);
    pomper_les_messages(fenetre);

    // SAFETY: la fenêtre est détruite ; retirer le pointeur d'état évite qu'un
    // message tardif ne le lise après la libération de la boîte.
    unsafe {
        SetWindowLongPtrW(fenetre, GWLP_USERDATA, 0);
        DeleteObject(police as HGDIOBJ);
    }

    // Un échec d'écriture prime sur la création : l'entrée a beau avoir été
    // assemblée en mémoire, l'appelant doit savoir que le disque n'a pas
    // suivi.
    if let Some(erreur) = etat.erreur.take() {
        return Err(erreur);
    }
    Ok(etat.cree)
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
    // Aucun `unwrap`, aucune indexation, aucune arithmétique susceptible de
    // déborder dans ce corps : `panic = "abort"` (`docs/design.md` §8)
    // transformerait la moindre panique en arrêt du processus, et une panique
    // traversant une frontière `extern "system"` n'est de toute façon pas
    // définie.
    let etat = etat_de(fenetre);

    match message {
        WM_COMMAND => {
            if etat.is_null() {
                return DefWindowProcW(fenetre, message, wparam, lparam);
            }
            let identifiant = (wparam & 0xFFFF) as u32;

            if identifiant == IDOK as u32 {
                match (*etat).etape {
                    Etape::Formulaire => tenter_creation(fenetre, etat),
                    Etape::Graine => tenter_enregistrement_graine(fenetre, etat),
                }
                return 0;
            }
            if identifiant == IDCANCEL as u32 {
                // À l'étape de la graine, « Terminer sans graine » ferme la
                // fenêtre sans rien annuler : l'entrée est déjà écrite, et
                // `cree` reste vrai.
                DestroyWindow(fenetre);
                return 0;
            }
            DefWindowProcW(fenetre, message, wparam, lparam)
        }

        WM_SETFOCUS => {
            if !etat.is_null() {
                let cible = match (*etat).etape {
                    Etape::Formulaire => (*etat).champ_titre,
                    Etape::Graine => (*etat).champ_graine,
                };
                SetFocus(cible);
            }
            0
        }

        WM_CLOSE => {
            // Ni `cree` ni `erreur` ne sont touchés ici : ils portent déjà
            // l'issue exacte, et une fermeture tardive ne doit pas la
            // réécrire.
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

/// Active ou désactive les contrôles pendant une écriture sur le disque.
///
/// # Safety
///
/// `etat` doit être le pointeur d'état non nul d'une fenêtre vivante.
unsafe fn basculer_saisie(etat: *mut Etat, actif: bool) {
    let actif = i32::from(actif);
    EnableWindow((*etat).bouton_ok, actif);
    EnableWindow((*etat).bouton_annuler, actif);
    EnableWindow((*etat).champ_titre, actif);
    EnableWindow((*etat).champ_adresse, actif);
    EnableWindow((*etat).champ_note, actif);
    EnableWindow((*etat).champ_graine, actif);
    EnableWindow((*etat).case_sans_controle, actif);
}

/// Crée l'entrée de portefeuille, réécrit le coffre, puis bascule vers
/// l'étape de la phrase mnémonique.
///
/// # Safety
///
/// `etat` doit être le pointeur d'état non nul de `fenetre`.
unsafe fn tenter_creation(fenetre: HWND, etat: *mut Etat) {
    // Les champs sont recopiés dans des locales : aucun emprunt de `*etat` ne
    // reste vivant pendant les appels qui réentrent dans le `WNDPROC`
    // (`UpdateWindow`, `SendMessageW`) ni pendant l'écriture du coffre.
    let champ_titre = (*etat).champ_titre;
    let statut = (*etat).etiquette_statut;
    let paths = (*etat).paths.clone();
    let coffre = (*etat).coffre;

    let titre = lire_champ_ordinaire(champ_titre);
    if !titre_utilisable(&titre) {
        // Refus non fermant, comme un formulaire HTML `required` : la fenêtre
        // reste ouverte et la saisie déjà faite est conservée.
        definir_texte(statut, ETAT_TITRE_VIDE);
        SetFocus(champ_titre);
        return;
    }
    let adresse = lire_champ_ordinaire((*etat).champ_adresse);
    let note = lire_champ_ordinaire((*etat).champ_note);

    definir_texte(statut, ETAT_CREATION);
    basculer_saisie(etat, false);
    UpdateWindow(fenetre);

    let champs = WalletFields {
        title: titre,
        address: adresse,
        note,
    };
    let mut rng = OsRng;
    let maintenant = time_fmt::now_unix_ms();
    let issue = commands::wallet::add_wallet(&mut *coffre, champs, maintenant, &mut rng)
        .and_then(|id| vault_ops::save(&paths, &mut *coffre, &mut rng).map(|_| id));

    basculer_saisie(etat, true);

    match issue {
        Ok(id) => {
            (*etat).id = Some(id);
            (*etat).cree = true;
            passer_a_l_etape_graine(etat);
        }
        Err(erreur) => {
            // Un vrai échec d'écriture, pas un refus de saisie : la fenêtre se
            // ferme et l'appelant rend l'erreur telle quelle, avec son message
            // complet — sur la sortie d'erreur du terminal, jamais dans un
            // contrôle visible de loin.
            (*etat).erreur = Some(erreur);
            DestroyWindow(fenetre);
        }
    }
}

/// Bascule la fenêtre de l'étape du formulaire à celle de la graine.
///
/// # Safety
///
/// `etat` doit être le pointeur d'état non nul d'une fenêtre vivante.
unsafe fn passer_a_l_etape_graine(etat: *mut Etat) {
    let groupe_formulaire = (*etat).groupe_formulaire;
    let groupe_graine = (*etat).groupe_graine;
    let champ_graine = (*etat).champ_graine;

    montrer(&groupe_formulaire, false);
    montrer(&groupe_graine, true);
    definir_texte((*etat).bouton_ok, BOUTON_GRAINE);
    definir_texte((*etat).bouton_annuler, BOUTON_TERMINER);
    definir_texte((*etat).etiquette_statut, ETAT_CREE);
    (*etat).etape = Etape::Graine;
    SetFocus(champ_graine);
}

/// Valide la phrase saisie et la scelle dans le fichier des graines.
///
/// # Safety
///
/// `etat` doit être le pointeur d'état non nul de `fenetre`.
unsafe fn tenter_enregistrement_graine(fenetre: HWND, etat: *mut Etat) {
    let champ_graine = (*etat).champ_graine;
    let case_sans_controle = (*etat).case_sans_controle;
    let statut = (*etat).etiquette_statut;
    let paths = (*etat).paths.clone();
    let coffre = (*etat).coffre;
    // Aucune indexation ni `unwrap` : à l'étape de la graine `id` est
    // toujours renseigné, mais un `None` inattendu se contente de ne rien
    // faire plutôt que de paniquer dans un `WNDPROC`.
    let Some(id) = (*etat).id else {
        return;
    };

    let saisie = lire_texte(champ_graine);
    if saisie.is_empty() {
        definir_texte(statut, ETAT_GRAINE_VIDE);
        SetFocus(champ_graine);
        return;
    }

    let phrase = Zeroizing::new(String::from_utf16_lossy(&saisie));
    drop(saisie);
    let mots = mots_de_la_phrase(&phrase);
    drop(phrase);

    let sans_controle = case_est_cochee(case_sans_controle);
    let issue = if sans_controle {
        WalletSeed::parse_sans_controle(mots)
    } else {
        WalletSeed::parse(mots)
    };
    let graine = match issue {
        Ok(graine) => graine,
        Err(erreur) => {
            // Le champ n'est **pas** vidé : voir la note de module — une
            // faute de frappe sur un mot ne doit pas coûter la ressaisie des
            // vingt-trois autres. Le message dit la nature du refus, jamais
            // quel mot ni combien de mots ont été saisis.
            definir_texte(statut, message_de_refus(&erreur));
            SetFocus(champ_graine);
            return;
        }
    };

    definir_texte(statut, ETAT_GRAINE_EN_COURS);
    basculer_saisie(etat, false);
    UpdateWindow(fenetre);

    let mut rng = OsRng;
    let issue = vault_ops::load_wallet_seeds(&paths, &*coffre).and_then(|mut magasin| {
        magasin.set(id, graine);
        vault_ops::save_wallet_seeds(&paths, &*coffre, &magasin, &mut rng)
    });

    basculer_saisie(etat, true);

    match issue {
        Ok(()) => {
            // Le champ est vidé avant la fermeture : rien ne reste dans le
            // contrôle une fois la phrase scellée.
            definir_texte(champ_graine, "");
            DestroyWindow(fenetre);
        }
        Err(erreur) => {
            // Fichier de graines illisible ou disque en échec : un vrai
            // échec, rendu à l'appelant. L'entrée, elle, est bien créée —
            // `cree` reste vrai, mais l'erreur prime dans `afficher`.
            definir_texte(champ_graine, "");
            (*etat).erreur = Some(erreur);
            DestroyWindow(fenetre);
        }
    }
}

/// Traduit un refus de validation en constante affichable.
///
/// Le bras fourre-tout est inévitable : `sidvault_core::Error` couvre tout
/// le noyau, et `parse` n'en rend que trois variantes. Le ramener au refus
/// le plus sévère plutôt qu'à une panique est la seule option tenable — ce
/// message s'affiche depuis un `WNDPROC`, où une panique tuerait le
/// processus (`docs/design.md` §8). Le test
/// `chaque_nature_de_refus_a_son_propre_message` tient lieu de garde-fou à
/// la place de l'exhaustivité du `match`.
pub(crate) fn message_de_refus(erreur: &sidvault_core::Error) -> &'static str {
    match erreur {
        sidvault_core::Error::MnemonicWordCount => ETAT_GRAINE_LONGUEUR,
        sidvault_core::Error::MnemonicUnknownWord => ETAT_GRAINE_MOT_INCONNU,
        _ => ETAT_GRAINE_CONTROLE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use windows_sys::Win32::UI::WindowsAndMessaging::PostMessageW;

    use sidvault_core::crypto::kdf::Argon2Params;
    use sidvault_core::rng::TestRng;

    const MDP: &[u8] = b"mot de passe de test pour la fenetre d'ajout";
    const CLE: &[u8] = &[0x22; 32];

    fn params() -> Argon2Params {
        Argon2Params {
            m_kib: 8192,
            t: 1,
            p: 1,
        }
    }

    /// Un vrai coffre sur disque, dans un répertoire temporaire, avec son
    /// fichier-clé à côté — et le coffre ouvert correspondant, tel que
    /// `super::ouverture::afficher` l'aurait rendu.
    fn coffre_de_test(dossier: &std::path::Path) -> (UnlockedVault, VaultPaths) {
        let paths = VaultPaths::resolve(Some(dossier.join("vault.svault")), None).unwrap();
        let mut rng = TestRng::new(5);
        let (mut coffre, _) = UnlockedVault::create(MDP, CLE, params(), 0, &mut rng).unwrap();
        let octets = coffre.serialize(&mut rng).unwrap();
        std::fs::write(paths.vault(), &octets).unwrap();
        std::fs::write(paths.keyfile(), CLE).unwrap();
        (coffre, paths)
    }

    #[test]
    fn la_classe_de_fenetre_s_enregistre() {
        assert!(register_class(), "classe de fenêtre non enregistrable");
        // Second appel : le `OnceLock` doit rendre le même verdict sans
        // réenregistrer, ce que Windows refuserait.
        assert!(register_class());
    }

    /// Le nom de classe ne doit heurter aucune de celles que ce binaire
    /// enregistre déjà, ni celle que la fenêtre de révélation prendra :
    /// deux `RegisterClassW` du même nom dans un même processus, le second
    /// échoue et la fenêtre ne s'affiche jamais.
    #[test]
    fn le_nom_de_classe_ne_heurte_pas_celles_du_binaire() {
        for autre in [
            "SidVaultFenetrePortefeuilleOuverture",
            "SidVaultFenetrePortefeuilleRevelation",
            "SidVaultFenetrePortefeuilleVerification",
            "SidVaultFenetreKitRecuperation",
            "SidVaultFenetreExportTotp",
            "SidVaultFenetreDeverrouillage",
        ] {
            assert_ne!(CLASSE, autre);
        }
    }

    /// Aucun message d'état ni libellé ne porte de secret ni de valeur
    /// interpolée : ce sont des constantes, et ce test épingle qu'elles le
    /// restent.
    #[test]
    fn aucun_message_d_etat_ne_porte_de_secret() {
        for message in [
            ETAT_TITRE_VIDE,
            ETAT_CREATION,
            ETAT_CREE,
            ETAT_GRAINE_VIDE,
            ETAT_GRAINE_LONGUEUR,
            ETAT_GRAINE_MOT_INCONNU,
            ETAT_GRAINE_CONTROLE,
            ETAT_GRAINE_EN_COURS,
            ETAT_AGENT_A_REDEMARRER,
            BOUTON_CREER,
            BOUTON_ANNULER,
            BOUTON_GRAINE,
            BOUTON_TERMINER,
            ETIQUETTE_GRAINE,
            ETIQUETTE_AVERTISSEMENT_GRAINE,
            ETIQUETTE_CASE_SANS_CONTROLE,
            TITRE,
        ] {
            assert!(!message.contains('{'), "message paramétré : {message}");
        }
    }

    /// Le message de refus par somme de contrôle doit **nommer** la case qui
    /// contourne la vérification, jamais la **pointer** (« ci-dessus » ou
    /// « ci-dessous ») : une direction serait juste aujourd'hui et
    /// redeviendrait fausse au prochain déplacement d'un contrôle, alors que
    /// nommer la case reste vrai quelle que soit la disposition. Le libellé
    /// cité doit rester identique à [`ETIQUETTE_CASE_SANS_CONTROLE`], sans
    /// quoi les deux finiraient par diverger sans que rien ne le signale.
    #[test]
    fn le_message_de_controle_nomme_la_case_sans_la_pointer() {
        assert!(
            ETAT_GRAINE_CONTROLE.contains(ETIQUETTE_CASE_SANS_CONTROLE),
            "le message ne cite pas le libellé exact de la case"
        );
        assert!(!ETAT_GRAINE_CONTROLE.contains("ci-dessus"));
        assert!(!ETAT_GRAINE_CONTROLE.contains("ci-dessous"));
    }

    /// La correspondance refus → message doit rester exhaustive et distincte :
    /// trois natures de refus, trois messages, aucun doublon.
    #[test]
    fn chaque_nature_de_refus_a_son_propre_message() {
        use sidvault_core::Error;
        let messages = [
            message_de_refus(&Error::MnemonicWordCount),
            message_de_refus(&Error::MnemonicUnknownWord),
            message_de_refus(&Error::MnemonicChecksum),
        ];
        // `to_vec` plutôt qu'un `dedup` direct sur le tableau : les méthodes
        // de tranche ne sont pas toutes exposées sur `[T; N]` (`dedup`, à la
        // différence de `sort_unstable`, ne l'est pas).
        let mut uniques = messages.to_vec();
        uniques.sort_unstable();
        uniques.dedup();
        assert_eq!(uniques.len(), 3, "deux refus partagent un message");
        for message in messages {
            assert!(!message.is_empty());
        }
    }

    #[test]
    fn un_titre_vide_ou_blanc_est_refuse() {
        assert!(!titre_utilisable(""));
        assert!(!titre_utilisable("   "));
        assert!(!titre_utilisable("\t \r\n"));
        assert!(titre_utilisable("Portefeuille froid"));
        // Le critère est exactement celui de `assemble_wallet`, qui rendrait
        // sinon `CliError::EmptyTitle`.
        assert!(titre_utilisable("  bordé d'espaces  "));
    }

    #[test]
    fn la_phrase_est_decoupee_et_mise_en_minuscules() {
        let mots = mots_de_la_phrase("  ABANDON   abandon\tAbOuT \n");
        assert_eq!(mots, vec!["abandon", "abandon", "about"]);
        assert!(mots_de_la_phrase("   ").is_empty());
    }

    /// Le découpage doit produire une liste que `WalletSeed::parse` accepte,
    /// depuis une saisie telle qu'un humain la tape (casse mêlée, espaces
    /// multiples) — c'est le seul lien entre cette fenêtre et la validation.
    #[test]
    fn une_phrase_saisie_a_la_main_est_acceptee_par_parse() {
        let phrase = "ABANDON abandon  Abandon abandon abandon abandon abandon abandon \
                      abandon abandon abandon ABOUT";
        let graine = WalletSeed::parse(mots_de_la_phrase(phrase)).expect("phrase valide");
        assert_eq!(graine.words().len(), 12);

        // Et une phrase invalide est bien refusée, sans que la fenêtre n'ait
        // à s'en mêler.
        assert!(WalletSeed::parse(mots_de_la_phrase("abandon about")).is_err());
    }

    /// Retrouve la fenêtre de cette classe, depuis le fil du test.
    fn trouver_la_fenetre() -> HWND {
        let nom = to_wide_null(CLASSE);
        // SAFETY: chaîne large valide et vivante pour la durée de l'appel ; un
        // titre nul demande « n'importe quelle fenêtre de cette classe ».
        unsafe {
            windows_sys::Win32::UI::WindowsAndMessaging::FindWindowW(nom.as_ptr(), ptr::null())
        }
    }

    /// Fait apparaître la **vraie** fenêtre sur son propre fil — `afficher`
    /// étant bloquante —, lui poste un `WM_CLOSE`, et vérifie qu'elle rend
    /// `Ok(false)` sans paniquer ni avoir rien écrit. Exerce d'un coup la
    /// création de la fenêtre, sa disposition, sa boucle de messages et son
    /// démontage.
    ///
    /// **Une erreur est acceptée comme un saut de ce test**, exactement comme
    /// dans `super::ouverture` : une machine d'intégration continue sans
    /// station de fenêtre utilisable ne peut pas créer de fenêtre du tout.
    #[test]
    fn une_vraie_fenetre_s_affiche_puis_se_ferme_sur_demande() {
        let dossier = tempfile::tempdir().unwrap();
        let (mut coffre, paths) = coffre_de_test(dossier.path());
        let chemin_graines = paths.wallet_seeds();

        let fil = std::thread::spawn(move || {
            let issue = afficher(&mut coffre, &paths, false);
            // Le coffre est rendu au fil du test pour vérifier qu'aucune
            // entrée n'y a été ajoutée.
            (issue, coffre)
        });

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
            let (issue, _) = fil.join().expect("le fil de la fenêtre a paniqué");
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

        let (issue, coffre) = fil.join().expect("le fil de la fenêtre a paniqué");
        match issue {
            Ok(false) => {}
            Ok(true) => panic!("la fenêtre a créé une entrée sans qu'on ait rien saisi"),
            Err(erreur) => panic!("issue inattendue : {erreur}"),
        }
        // Une annulation n'écrit rien : ni entrée dans le coffre, ni fichier
        // de graines sur le disque.
        assert!(
            coffre.list().is_empty(),
            "une entrée a été créée malgré tout"
        );
        assert!(
            !chemin_graines.exists(),
            "un fichier de graines a été écrit malgré l'annulation"
        );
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
