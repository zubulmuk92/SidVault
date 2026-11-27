//! Écran de vérification d'une phrase mnémonique — second temps du flux
//! `sidvault verify-wallet-seed --fenetre`, après [`super::ouverture`].
//!
//! # Ce que cet écran fait, et ce qu'il ne fait pas
//!
//! Il répond à une seule question : « la phrase de mon papier est-elle bien
//! celle qui est enregistrée ? ». Il ne l'affiche pas, ne l'enregistre pas,
//! ne la modifie pas. Trois conséquences dans le code ci-dessous :
//!
//! 1. **Rien n'est écrit, structurellement.** Cet `Etat` ne porte ni
//!    `VaultPaths` ni pointeur vers l'`UnlockedVault`, contrairement à ceux
//!    de [`super::ajout`] et [`super::revelation`] : le magasin de graines
//!    est lu **avant** la création de la fenêtre et le `WNDPROC` n'en tient
//!    plus qu'une copie déchiffrée en mémoire. Aucun chemin d'écriture
//!    n'existe donc, plutôt que d'exister sans être emprunté.
//! 2. **La phrase enregistrée ne sort de nulle part.** Ni titre de fenêtre —
//!    lisible par `EnumWindows` depuis n'importe quel processus de la
//!    session —, ni étiquette de verdict, ni erreur rendue à l'appelant n'en
//!    recopient un mot. Tous les messages sont des constantes, jamais des
//!    formats, et aucun ne dit non plus quel mot ni combien de mots ont été
//!    saisis.
//! 3. **La phrase candidate n'est jamais visible** : champ `ES_PASSWORD`,
//!    comme celui de [`super::ajout`], et tout octet dérivé d'elle vit dans
//!    un `Zeroizing`. Le champ est vidé sur le seul chemin de fermeture.
//!
//! # Le candidat est lu par `parse_sans_controle`
//!
//! Délibérément, et pour deux raisons (spec du 2026-09-07 §4.4) : cette
//! fenêtre n'écrit rien, donc une somme de contrôle fausse ne protégerait de
//! rien — la phrase ne correspondrait simplement pas —, et une graine
//! Electrum enregistrée par le contournement de `--sans-controle` doit
//! pouvoir se vérifier sans avoir à répéter l'échappatoire.
//!
//! # Un verdict négatif ne referme pas la fenêtre, et ne vide pas le champ
//!
//! Même raison qu'à l'ajout : retaper vingt-quatre mots pour une faute sur
//! l'un d'eux ferait abandonner la vérification, c'est-à-dire le résultat
//! que cet écran existe pour obtenir. Seule la fermeture demandée (bouton,
//! Échap, Alt+F4, croix) referme cette fenêtre — un verdict, quel qu'il
//! soit, ne fait qu'écrire dans l'étiquette d'état.
//!
//! Conséquence portée jusque dans le noyau : `verifie` est appelable N fois
//! sur les mêmes mots enregistrés, ce qui a invalidé deux des
//! justifications de son canal de temps résiduel — voir sa documentation
//! dans `sidvault_core::wallet_seed`.

use std::ptr;
use std::sync::OnceLock;

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{DeleteObject, HGDIOBJ};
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
use sidvault_core::wallet_seed::{WalletSeed, WalletSeedStore};
use sidvault_core::UnlockedVault;

use crate::errors::CliError;
use crate::paths::VaultPaths;
use crate::vault_ops;

use super::ajout::{message_de_refus, mots_de_la_phrase, ETIQUETTE_GRAINE, MAX_GRAINE};
use super::win32::{
    amener_au_premier_plan, appliquer_police, creer_controle, creer_etiquette, definir_texte,
    ligne, lire_texte, police_systeme, pomper_les_messages, to_wide_null, Place, LARGEUR_CLIENT,
    MARGE,
};

/// Nom de classe de fenêtre, propre à cet écran. Distinct de celles de
/// l'écran d'ouverture (`SidVaultFenetrePortefeuilleOuverture`), d'ajout
/// (`SidVaultFenetrePortefeuilleAjout`) et de révélation
/// (`SidVaultFenetrePortefeuilleRevelation`), des deux que ce binaire
/// enregistre déjà (`SidVaultFenetreKitRecuperation`,
/// `SidVaultFenetreExportTotp`) et de celle de l'agent
/// (`SidVaultFenetreDeverrouillage`) : deux `RegisterClassW` du même nom dans
/// un même processus, le second échoue et la fenêtre ne s'affiche jamais.
const CLASSE: &str = "SidVaultFenetrePortefeuilleVerification";

/// Titre de la fenêtre. Constante, et **volontairement muette sur l'entrée
/// consultée** : un titre est lisible dans la barre des tâches et par
/// `EnumWindows` depuis n'importe quel processus de la session.
const TITRE: &str = "SidVault — vérifier une phrase mnémonique";

/// Identifiants des contrôles. `IDOK` et `IDCANCEL` (1 et 2) restent ceux des
/// deux boutons — vérifier, fermer.
const ID_CHAMP_PHRASE: usize = 301;
/// L'étiquette de verdict porte un identifiant, contrairement à celles des
/// deux écrans voisins qui n'en ont pas besoin : c'est par lui que les tests
/// de cet écran lisent le verdict affiché, seule façon de vérifier
/// **lequel** des messages est sorti plutôt que le simple fait que la
/// fenêtre n'a pas paniqué. Un `STATIC` sans `SS_NOTIFY` n'émet aucune
/// notification, cet identifiant n'apparaît donc jamais dans un `WM_COMMAND`.
const ID_ETIQUETTE_VERDICT: usize = 302;

/// Disposition, en pixels de la zone client. La marge et la largeur sont
/// celles des quatre écrans : voir [`super::win32::MARGE`].
const HAUTEUR_CLIENT: i32 = 284;
const LARGEUR_BOUTON: i32 = 160;
const Y_BOUTONS: i32 = 240;

/// Libellés des deux boutons.
const BOUTON_VERIFIER: &str = "Vérifier";
const BOUTON_FERMER: &str = "Fermer";

/// Étiquettes fixes.
const INTRO: &str = "Saisissez la phrase de votre sauvegarde papier : SidVault dira si elle \
                     correspond à celle enregistrée pour ce portefeuille, sans jamais afficher \
                     celle-ci.";
const AVERTISSEMENT: &str = "La saisie reste masquée, et rien n'est écrit : cette fenêtre \
                             compare, elle ne révèle pas la phrase enregistrée et ne la remplace \
                             pas.";

/// Messages de verdict et d'état : des constantes, jamais un format. Aucun ne
/// recopie un mot de la phrase, ni sa position, ni le nombre de mots saisis,
/// ni le titre de l'entrée.
const ETAT_CORRESPOND: &str = "Cette phrase est bien celle enregistrée pour ce portefeuille.";
const ETAT_NE_CORRESPOND_PAS: &str =
    "Cette phrase n'est PAS celle enregistrée. Rien n'a été modifié, et la phrase enregistrée \
     n'a pas été affichée.";
const ETAT_SAISIE_VIDE: &str = "Saisissez la phrase à vérifier, ou fermez cette fenêtre.";
const ETAT_AUCUNE_GRAINE: &str =
    "Aucune graine n'est enregistrée pour ce portefeuille : il n'y a rien à vérifier.";

/// État d'une fenêtre ouverte, atteint par le `WNDPROC` via `GWLP_USERDATA`.
///
/// **Jamais emprunté durablement**, pour la même raison que dans les trois
/// écrans voisins : `SendMessageW` et `SetWindowTextW` réentrent dans le
/// `WNDPROC`, et un `&mut` vivant pendant ces appels serait un alias mutable.
struct Etat {
    /// Champ masqué de la phrase candidate.
    champ_phrase: HWND,
    /// Étiquette où le verdict s'affiche — et où il **reste**, cette fenêtre
    /// étant le seul endroit où il existe.
    etiquette_verdict: HWND,
    /// Magasin de graines déchiffré, lu avant la création de la fenêtre.
    ///
    /// Possédé plutôt qu'emprunté : `Etat` transite par un pointeur brut, et
    /// une durée de vie ne survit pas à ce voyage. Le garder ici plutôt que
    /// de le relire à chaque pression sur « Vérifier » évite toute
    /// entrée-sortie et tout chemin d'échec dans le `WNDPROC`, où une panique
    /// tuerait le processus. Il porte les graines de **tout** le coffre en
    /// clair pour la durée de la fenêtre, ce qui est exactement ce que fait
    /// déjà le chemin terminal pendant sa saisie masquée — et une classe de
    /// moins que l'`UnlockedVault` que ce même processus détient par
    /// ailleurs. `WalletSeed` étant `ZeroizeOnDrop`, la destruction de cette
    /// boîte les efface.
    magasin: WalletSeedStore,
    /// Entrée vérifiée. Jamais affichée, jamais journalisée.
    id: EntryId,
    /// Vrai dès qu'une comparaison a réellement eu lieu — c'est-à-dire dès
    /// que `verifie` a rendu un `Some`, **quel qu'en soit le verdict**. C'est
    /// cette valeur, et jamais le verdict, que [`afficher`] rend : voir sa
    /// documentation.
    comparaison_effectuee: bool,
}

fn register_class() -> bool {
    static ENREGISTREE: OnceLock<bool> = OnceLock::new();
    *ENREGISTREE.get_or_init(|| super::win32::enregistrer_classe(CLASSE, Some(wnd_proc)))
}

/// Champ masqué de saisie de la phrase — même contrôle, même borne et même
/// masquage que celui de [`super::ajout`].
fn creer_champ_phrase(parent: HWND, y: i32) -> HWND {
    let champ = creer_controle(
        parent,
        "EDIT",
        "",
        WS_BORDER | WS_TABSTOP | (ES_LEFT | ES_PASSWORD | ES_AUTOHSCROLL) as u32,
        ligne(y, 24),
        ID_CHAMP_PHRASE,
    );
    if !champ.is_null() {
        // SAFETY: `champ` vient d'être créé et est une fenêtre valide ;
        // `EM_SETLIMITTEXT` borne la longueur acceptée sans toucher au
        // contenu.
        unsafe {
            SendMessageW(champ, EM_SETLIMITTEXT, MAX_GRAINE as WPARAM, 0);
        }
    }
    champ
}

/// Ouvre la fenêtre de vérification pour l'entrée `id` et **bloque** jusqu'à
/// sa fermeture.
///
/// **Le booléen rendu n'est jamais le verdict.** Il dit si la comparaison a
/// **pu** avoir lieu, exactement comme le code de sortie de
/// `verify-wallet-seed` en mode terminal (spec du 2026-09-07 §4.4) — un
/// booléen qui porterait « ça correspond / ça ne correspond pas » ferait de
/// cette commande, et par ricochet de la commande Tauri qui la lance, un
/// oracle interrogeable en boucle. « Ça correspond » et « ça ne correspond
/// pas » rendent donc tous deux `Ok(true)`, indiscernables de l'extérieur.
///
/// - `Ok(true)` : au moins une comparaison a eu lieu, son verdict a été
///   montré dans la fenêtre. C'est là qu'il reste.
/// - `Ok(false)` : aucune comparaison n'a eu lieu — fenêtre refermée sans
///   rien saisir, ou aucune graine enregistrée pour cette entrée, cas que la
///   fenêtre annonce elle-même avant que l'utilisateur ne tape quoi que ce
///   soit. Les deux se traduisent par un code de sortie non nul, comme sur
///   le chemin terminal.
/// - `Err(_)` : un vrai échec — magasin de graines illisible, fenêtre
///   impossible à créer. Jamais une phrase refusée, qui laisse la fenêtre
///   ouverte.
pub fn afficher(vault: &UnlockedVault, paths: &VaultPaths, id: EntryId) -> Result<bool, CliError> {
    // Lu **avant** toute fenêtre, comme dans [`super::revelation`] : un
    // magasin illisible est un vrai échec, que l'appelant doit voir sur la
    // sortie d'erreur du terminal avec son message complet — pas dans une
    // étiquette d'une fenêtre visible de loin.
    let magasin = vault_ops::load_wallet_seeds(paths, vault)?;
    // L'absence de graine est connue ici, avant la fenêtre : elle sert à
    // désactiver d'emblée la saisie plutôt qu'à laisser taper vingt-quatre
    // mots pour rien. Ce n'est pas un échec — la fenêtre s'ouvre et le dit,
    // exactement comme le chemin terminal l'imprime avant de sortir en
    // erreur.
    let graine_enregistree = magasin.get(&id).is_some();

    if !register_class() {
        return Err(CliError::Io(
            "impossible d'enregistrer la classe de la fenêtre de vérification".to_owned(),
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
        ((ecran_l - largeur) / 2, (ecran_h - hauteur) / 4)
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
            "impossible de créer la fenêtre de vérification de la phrase".to_owned(),
        ));
    }

    let police = police_systeme();

    // Les contrôles sont créés **après** `CreateWindowExW` plutôt que dans un
    // `WM_CREATE`, et **tous** au démarrage : le `WNDPROC` n'a alors jamais à
    // traiter de message avant que son état ne soit installé, ni à créer quoi
    // que ce soit pendant qu'il en traite un.
    let etiquette_intro = creer_etiquette(fenetre, INTRO, 14, 48);
    let etiquette_phrase = creer_etiquette(fenetre, ETIQUETTE_GRAINE, 70, 18);
    let champ_phrase = creer_champ_phrase(fenetre, 92);
    let etiquette_avertissement = creer_etiquette(fenetre, AVERTISSEMENT, 124, 48);
    // Trois lignes : le plus long des messages affichables ici
    // ([`ETAT_NE_CORRESPOND_PAS`], et les refus de [`message_de_refus`]) en
    // occupe deux à cette largeur, la troisième est la marge d'erreur d'une
    // police que le système choisit.
    let etiquette_verdict = creer_controle(
        fenetre,
        "STATIC",
        "",
        0,
        ligne(180, 48),
        ID_ETIQUETTE_VERDICT,
    );
    let bouton_verifier = creer_controle(
        fenetre,
        "BUTTON",
        BOUTON_VERIFIER,
        WS_TABSTOP,
        Place {
            x: LARGEUR_CLIENT - MARGE - LARGEUR_BOUTON,
            y: Y_BOUTONS,
            largeur: LARGEUR_BOUTON,
            hauteur: 28,
        },
        IDOK as usize,
    );
    let bouton_fermer = creer_controle(
        fenetre,
        "BUTTON",
        BOUTON_FERMER,
        WS_TABSTOP,
        Place {
            x: LARGEUR_CLIENT - MARGE - 2 * LARGEUR_BOUTON - 8,
            y: Y_BOUTONS,
            largeur: LARGEUR_BOUTON,
            hauteur: 28,
        },
        IDCANCEL as usize,
    );

    for controle in [
        etiquette_intro,
        etiquette_phrase,
        champ_phrase,
        etiquette_avertissement,
        etiquette_verdict,
        bouton_verifier,
        bouton_fermer,
    ] {
        if !controle.is_null() {
            appliquer_police(controle, police);
        }
    }

    if !graine_enregistree {
        // Dit d'emblée, et la saisie fermée avec : il n'y a rien à comparer,
        // et laisser taper vingt-quatre mots avant de l'annoncer serait une
        // perte de temps gratuite. Le bouton « Fermer » reste seul actif.
        definir_texte(etiquette_verdict, ETAT_AUCUNE_GRAINE);
        // SAFETY: les deux contrôles sont soit valides, soit nuls —
        // `EnableWindow` sur une fenêtre nulle échoue proprement, sans effet.
        unsafe {
            EnableWindow(champ_phrase, 0);
            EnableWindow(bouton_verifier, 0);
        }
    }

    let mut etat = Box::new(Etat {
        champ_phrase,
        etiquette_verdict,
        magasin,
        id,
        comparaison_effectuee: false,
    });
    let etat_ptr: *mut Etat = &mut *etat;
    // SAFETY: `fenetre` est valide, et `etat` vit jusqu'à la fin de cette
    // fonction — c'est-à-dire après la destruction de la fenêtre, donc après
    // le dernier message susceptible de lire ce pointeur.
    unsafe {
        SetWindowLongPtrW(fenetre, GWLP_USERDATA, etat_ptr as isize);
    }

    // Le focus va au champ quand il y a quelque chose à comparer, au bouton
    // de fermeture sinon : donner le focus à un contrôle désactivé ne fait
    // rien de bon.
    let focus = if graine_enregistree {
        champ_phrase
    } else {
        bouton_fermer
    };
    amener_au_premier_plan(fenetre, focus);
    // La boucle partagée suffit ici : Entrée vaut « Vérifier », Échap
    // « Fermer » — l'usage attendu d'un formulaire, et non le cas particulier
    // de [`super::revelation`], où Entrée ne doit pas copier un secret.
    pomper_les_messages(fenetre);

    // SAFETY: la fenêtre est détruite ; retirer le pointeur d'état évite qu'un
    // message tardif ne le lise après la libération de la boîte.
    unsafe {
        SetWindowLongPtrW(fenetre, GWLP_USERDATA, 0);
        DeleteObject(police as HGDIOBJ);
    }

    Ok(etat.comparaison_effectuee)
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
                tenter_verification(etat);
                return 0;
            }
            if identifiant == IDCANCEL as u32 {
                fermer(fenetre, etat);
                return 0;
            }
            DefWindowProcW(fenetre, message, wparam, lparam)
        }

        WM_SETFOCUS => {
            if !etat.is_null() {
                SetFocus((*etat).champ_phrase);
            }
            0
        }

        WM_CLOSE => {
            fermer(fenetre, etat);
            0
        }

        WM_DESTROY => {
            PostQuitMessage(0);
            0
        }

        _ => DefWindowProcW(fenetre, message, wparam, lparam),
    }
}

/// Vide le champ de la phrase candidate, puis détruit la fenêtre.
///
/// **Le seul chemin de fermeture**, appelé par le bouton comme par `WM_CLOSE`
/// (croix, Alt+F4, Échap) : le tampon interne d'un contrôle `EDIT` appartient
/// à `user32` et rien ne permet de l'effacer soi-même, lui réécrire une
/// chaîne vide est le seul levier disponible et il ne doit être oublié sur
/// aucune sortie. Aucun verdict n'emprunte ce chemin — c'est tout l'objet de
/// cet écran.
///
/// # Safety
///
/// `fenetre` doit être valide ; `etat` est son pointeur d'état, possiblement
/// nul (message reçu avant l'installation de l'état).
unsafe fn fermer(fenetre: HWND, etat: *mut Etat) {
    if !etat.is_null() {
        definir_texte((*etat).champ_phrase, "");
    }
    DestroyWindow(fenetre);
}

/// Compare la phrase saisie à celle enregistrée, et affiche le verdict.
///
/// La fenêtre **reste ouverte** dans tous les cas, y compris sur un verdict
/// négatif : voir l'en-tête du module.
///
/// # Safety
///
/// `etat` doit être le pointeur d'état non nul d'une fenêtre vivante.
unsafe fn tenter_verification(etat: *mut Etat) {
    // Les champs sont recopiés dans des locales : aucun emprunt de `*etat` ne
    // reste vivant pendant les appels qui réentrent dans le `WNDPROC`
    // (`SetWindowTextW`, `SendMessageW`).
    let champ_phrase = (*etat).champ_phrase;
    let verdict_affiche = (*etat).etiquette_verdict;
    let id = (*etat).id;

    // Traité **avant** de regarder le champ : il est désactivé dans ce cas,
    // mais la boucle de messages poste tout de même `IDOK` sur Entrée, et
    // remplacer « rien à vérifier » par « saisissez la phrase » réclamerait
    // une saisie qui ne servirait à rien.
    if (*etat).magasin.get(&id).is_none() {
        definir_texte(verdict_affiche, ETAT_AUCUNE_GRAINE);
        return;
    }

    let saisie = lire_texte(champ_phrase);
    if saisie.is_empty() {
        definir_texte(verdict_affiche, ETAT_SAISIE_VIDE);
        SetFocus(champ_phrase);
        return;
    }

    let phrase = Zeroizing::new(String::from_utf16_lossy(&saisie));
    drop(saisie);
    let mots = mots_de_la_phrase(&phrase);
    drop(phrase);

    // `parse_sans_controle`, jamais `parse` : voir l'en-tête du module. La
    // somme de contrôle n'est donc jamais un motif de refus ici, et le
    // message qui en parle — qui renvoie à une case à cocher absente de cet
    // écran — est inatteignable ; c'est ce que fige le test
    // `une_somme_de_controle_fausse_est_comparee_et_non_refusee`.
    let candidate = match WalletSeed::parse_sans_controle(mots) {
        Ok(candidate) => candidate,
        Err(erreur) => {
            // Le champ n'est **pas** vidé, pour la même raison que sur un
            // verdict négatif. Le message dit la nature du refus, jamais quel
            // mot ni combien de mots ont été saisis.
            definir_texte(verdict_affiche, message_de_refus(&erreur));
            SetFocus(champ_phrase);
            return;
        }
    };

    // Emprunt **partagé** du magasin, le temps d'un appel qui ne touche à
    // aucune API Win32 et ne peut donc pas réentrer dans le `WNDPROC` :
    // aucun alias mutable ne peut naître entre-temps.
    let verdict = (*etat).magasin.verifie(&id, &candidate);
    let message = match verdict {
        Some(true) => ETAT_CORRESPOND,
        Some(false) => ETAT_NE_CORRESPOND_PAS,
        // Inatteignable : l'absence de graine est traitée en tête de cette
        // fonction. Rendu tout de même plutôt que dépiauté par un `unwrap`,
        // qui tuerait le processus (`panic = "abort"`).
        None => ETAT_AUCUNE_GRAINE,
    };
    // Les deux verdicts comptent pour une comparaison, et rien ne distingue
    // le « oui » du « non » au-delà du texte affiché : c'est la définition du
    // booléen que rend [`afficher`].
    if verdict.is_some() {
        (*etat).comparaison_effectuee = true;
    }

    definir_texte(verdict_affiche, message);
    // Le focus revient à la saisie, jamais vidée : un verdict négatif se
    // corrige mot par mot.
    SetFocus(champ_phrase);
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::{Mutex, MutexGuard};

    use windows_sys::Win32::UI::Input::KeyboardAndMouse::IsWindowEnabled;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        FindWindowW, GetDlgItem, IsWindow, PostMessageW, SetWindowTextW,
    };

    use sidvault_core::crypto::kdf::Argon2Params;
    use sidvault_core::rng::TestRng;

    use crate::commands;
    use crate::entry_input::WalletFields;

    const MDP: &[u8] = b"mot de passe de test pour la fenetre de verification";
    const CLE: &[u8] = &[0x44; 32];

    /// Une phrase BIP-39 valide, faite de mots de la liste anglaise. Ce n'est
    /// la graine d'aucun portefeuille réel : douze fois le premier mot de la
    /// liste, plus la somme de contrôle qui va avec.
    const PHRASE_ENREGISTREE: &str = "abandon abandon abandon abandon abandon abandon abandon \
                                      abandon abandon abandon abandon about";
    /// Une autre phrase valide, du même nombre de mots : la comparaison ne
    /// peut donc pas se décider sur la longueur.
    const PHRASE_ETRANGERE: &str =
        "legal winner thank year wave sausage worth useful legal winner thank yellow";
    /// Mots tous de la liste, somme de contrôle fausse — c'est
    /// [`PHRASE_ENREGISTREE`] dont le dernier mot est revenu à « abandon ».
    const PHRASE_SOMME_FAUSSE: &str = "abandon abandon abandon abandon abandon abandon abandon \
                                       abandon abandon abandon abandon abandon";

    /// Les tests qui créent une vraie fenêtre partagent le même nom de
    /// classe, et `FindWindowW` ne sait pas les distinguer : sans ce verrou,
    /// `cargo test` les exécutant en parallèle, l'un fermerait la fenêtre de
    /// l'autre et les deux échoueraient de façon non reproductible.
    static VERROU_FENETRE: Mutex<()> = Mutex::new(());

    /// Prend le verrou de la fenêtre pour la durée du test. Un test qui
    /// panique empoisonne le verrou sans rendre Windows inutilisable : on le
    /// reprend, pour qu'un seul échec réel ne se transforme pas en cascade
    /// d'échecs de verrou masquant sa cause.
    fn serialiser() -> MutexGuard<'static, ()> {
        VERROU_FENETRE.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn params() -> Argon2Params {
        Argon2Params {
            m_kib: 8192,
            t: 1,
            p: 1,
        }
    }

    /// Un vrai coffre sur disque, avec son fichier-clé et une entrée de
    /// portefeuille — c'est-à-dire l'état exact dans lequel
    /// `super::ouverture::afficher` puis `selector::resolve` laissent le
    /// programme au moment où cet écran s'ouvre.
    fn coffre_de_test(dossier: &std::path::Path) -> (UnlockedVault, VaultPaths, EntryId) {
        let paths = VaultPaths::resolve(Some(dossier.join("vault.svault")), None).unwrap();
        let mut rng = TestRng::new(23);
        let (mut coffre, _) = UnlockedVault::create(MDP, CLE, params(), 0, &mut rng).unwrap();
        let id = commands::wallet::add_wallet(
            &mut coffre,
            WalletFields {
                title: "Portefeuille froid".to_owned(),
                address: String::new(),
                note: String::new(),
            },
            0,
            &mut rng,
        )
        .unwrap();
        let octets = coffre.serialize(&mut rng).unwrap();
        std::fs::write(paths.vault(), &octets).unwrap();
        std::fs::write(paths.keyfile(), CLE).unwrap();
        (coffre, paths, id)
    }

    /// Enregistre [`PHRASE_ENREGISTREE`] pour `id`, comme l'aurait fait
    /// `add-wallet`.
    fn enregistrer_une_graine(paths: &VaultPaths, coffre: &UnlockedVault, id: EntryId) {
        let graine = WalletSeed::parse(mots_de_la_phrase(PHRASE_ENREGISTREE)).unwrap();
        let mut magasin = vault_ops::load_wallet_seeds(paths, coffre).unwrap();
        magasin.set(id, graine);
        let mut rng = TestRng::new(29);
        vault_ops::save_wallet_seeds(paths, coffre, &magasin, &mut rng).unwrap();
    }

    #[test]
    fn la_classe_de_fenetre_s_enregistre() {
        assert!(register_class(), "classe de fenêtre non enregistrable");
        // Second appel : le `OnceLock` doit rendre le même verdict sans
        // réenregistrer, ce que Windows refuserait.
        assert!(register_class());
    }

    /// Le nom de classe ne doit heurter aucune de celles que ce binaire
    /// enregistre déjà : deux `RegisterClassW` du même nom dans un même
    /// processus, le second échoue et la fenêtre ne s'affiche jamais.
    #[test]
    fn le_nom_de_classe_ne_heurte_pas_celles_du_binaire() {
        for autre in [
            "SidVaultFenetrePortefeuilleOuverture",
            "SidVaultFenetrePortefeuilleAjout",
            "SidVaultFenetrePortefeuilleRevelation",
            "SidVaultFenetreKitRecuperation",
            "SidVaultFenetreExportTotp",
            "SidVaultFenetreDeverrouillage",
        ] {
            assert_ne!(CLASSE, autre);
        }
    }

    /// Aucun message, aucun libellé, aucun titre ne porte de valeur
    /// interpolée : ce sont des constantes, et ce test épingle qu'elles le
    /// restent. C'est la garantie qu'aucun mot de la phrase, aucune position
    /// et aucun nombre de mots saisis ne peut sortir par un message.
    #[test]
    fn aucun_message_ne_porte_de_valeur_interpolee() {
        for message in [
            ETAT_CORRESPOND,
            ETAT_NE_CORRESPOND_PAS,
            ETAT_SAISIE_VIDE,
            ETAT_AUCUNE_GRAINE,
            BOUTON_VERIFIER,
            BOUTON_FERMER,
            INTRO,
            AVERTISSEMENT,
            TITRE,
        ] {
            assert!(!message.contains('{'), "message paramétré : {message}");
        }
        // Le titre, lisible par tout processus voisin, ne nomme pas l'entrée.
        assert!(!TITRE.contains("Portefeuille"));
    }

    /// Les deux verdicts sont deux messages distincts, et celui du refus ne
    /// laisse pas croire qu'une modification a eu lieu.
    #[test]
    fn les_deux_verdicts_disent_deux_choses_differentes() {
        assert_ne!(ETAT_CORRESPOND, ETAT_NE_CORRESPOND_PAS);
        assert!(ETAT_NE_CORRESPOND_PAS.contains("Rien n'a été modifié"));
        assert!(ETAT_NE_CORRESPOND_PAS.contains("n'a pas été affichée"));
    }

    /// Retrouve la fenêtre de cette classe, depuis le fil du test.
    fn trouver_la_fenetre() -> HWND {
        let nom = to_wide_null(CLASSE);
        // SAFETY: chaîne large valide et vivante pour la durée de l'appel ; un
        // titre nul demande « n'importe quelle fenêtre de cette classe ».
        unsafe { FindWindowW(nom.as_ptr(), ptr::null()) }
    }

    /// Retrouve un contrôle enfant par son identifiant, en réessayant.
    ///
    /// `trouver_la_fenetre` ne voit que la fenêtre de premier niveau, créée
    /// par `CreateWindowExW` **avant** ses contrôles enfants : sous charge,
    /// l'appelant peut donc s'exécuter dans la fenêtre de temps où la fenêtre
    /// existe déjà mais pas encore ses contrôles.
    ///
    /// **Ne panique jamais** : appelée avant la tentative de fermeture de
    /// [`afficher_piloter_puis_fermer`], y paniquer laisserait la fenêtre
    /// ouverte, et le test suivant, qui cherche une fenêtre par le même nom
    /// de classe, la retrouverait à la place de la sienne.
    fn controle(fenetre: HWND, id: usize) -> HWND {
        for _ in 0..200 {
            // SAFETY: `fenetre` est une fenêtre valide de cette classe.
            let enfant = unsafe { GetDlgItem(fenetre, id as i32) };
            if !enfant.is_null() {
                return enfant;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        ptr::null_mut()
    }

    /// Texte d'un contrôle, lu depuis le fil du test.
    fn texte(controle: HWND) -> String {
        String::from_utf16_lossy(&lire_texte(controle))
    }

    /// Écrit un texte dans le champ de saisie, depuis le fil du test — ce que
    /// fait la frappe de l'utilisateur, sans avoir à simuler des touches.
    fn saisir(champ: HWND, texte: &str) {
        let large = to_wide_null(texte);
        // SAFETY: `champ` est un contrôle valide et la chaîne large vit pour
        // la durée de l'appel.
        unsafe {
            SetWindowTextW(champ, large.as_ptr());
        }
    }

    /// Presse « Vérifier » et **attend** que la fenêtre ait fini de traiter
    /// la demande : `SendMessageW` depuis un autre fil bloque jusqu'à ce que
    /// le fil de la fenêtre ait dépilé le message, ce qui rend le verdict
    /// lisible juste après sans aucune attente arbitraire.
    fn presser_verifier(fenetre: HWND) {
        // SAFETY: `fenetre` est valide et pompe ses messages ; `WM_COMMAND`
        // avec `IDOK` est exactement ce que poste un clic sur le bouton.
        unsafe {
            SendMessageW(fenetre, WM_COMMAND, IDOK as WPARAM, 0);
        }
    }

    /// Fait apparaître la **vraie** fenêtre sur son propre fil — `afficher`
    /// étant bloquante —, appelle `piloter` avec la fenêtre trouvée, lui poste
    /// un `WM_CLOSE`, et rend son issue.
    ///
    /// `None` veut dire « aucune fenêtre n'a pu être créée, et `afficher` a
    /// bien rendu une erreur » : **un saut du test**, exactement comme dans
    /// les trois écrans voisins — une machine d'intégration continue sans
    /// station de fenêtre utilisable ne peut pas créer de fenêtre du tout, et
    /// l'y faire échouer signalerait un défaut là où il n'y en a pas.
    fn afficher_piloter_puis_fermer(
        coffre: UnlockedVault,
        paths: VaultPaths,
        id: EntryId,
        piloter: impl FnOnce(HWND),
    ) -> Option<Result<bool, CliError>> {
        let fil = std::thread::spawn(move || afficher(&coffre, &paths, id));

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
            let issue = fil.join().expect("le fil de la fenêtre a paniqué");
            assert!(
                issue.is_err(),
                "aucune fenêtre trouvée, mais `afficher` n'a pas rendu d'erreur"
            );
            return None;
        }

        piloter(fenetre);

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

        Some(fil.join().expect("le fil de la fenêtre a paniqué"))
    }

    /// Le cœur de cet écran : un verdict négatif s'affiche, la fenêtre
    /// **reste ouverte**, le champ **reste intact**, et la phrase corrigée
    /// sur place donne le verdict positif — sans que rien n'ait été écrit sur
    /// le disque.
    #[test]
    fn un_verdict_negatif_laisse_la_fenetre_ouverte_et_le_champ_intact() {
        let _verrou = serialiser();
        let dossier = tempfile::tempdir().unwrap();
        let (coffre, paths, id) = coffre_de_test(dossier.path());
        enregistrer_une_graine(&paths, &coffre, id);
        let chemin_graines = paths.wallet_seeds();
        let avant = std::fs::read(&chemin_graines).unwrap();

        let mut constats = Vec::new();
        let Some(issue) = afficher_piloter_puis_fermer(coffre, paths, id, |fenetre| {
            let champ = controle(fenetre, ID_CHAMP_PHRASE);
            let verdict = controle(fenetre, ID_ETIQUETTE_VERDICT);
            if champ.is_null() || verdict.is_null() {
                constats.push(("contrôles introuvables".to_owned(), String::new()));
                return;
            }

            saisir(champ, PHRASE_ETRANGERE);
            presser_verifier(fenetre);
            constats.push((texte(verdict), ETAT_NE_CORRESPOND_PAS.to_owned()));
            // La fenêtre est toujours là, et le champ n'a pas été vidé.
            // SAFETY: `IsWindow` accepte n'importe quelle poignée.
            constats.push((
                (unsafe { IsWindow(fenetre) } != 0).to_string(),
                true.to_string(),
            ));
            constats.push((texte(champ), PHRASE_ETRANGERE.to_owned()));

            // Corrigée sur place, sans rien retaper d'autre.
            saisir(champ, PHRASE_ENREGISTREE);
            presser_verifier(fenetre);
            constats.push((texte(verdict), ETAT_CORRESPOND.to_owned()));
        }) else {
            return;
        };

        // Vérifié seulement maintenant, la fenêtre déjà refermée : un échec
        // d'assertion ne doit pas empêcher la fermeture d'avoir été tentée.
        for (obtenu, attendu) in constats {
            assert_eq!(obtenu, attendu);
        }
        assert_eq!(
            issue.as_ref().map_err(|e| e.to_string()),
            Ok(&true),
            "une comparaison a bien eu lieu"
        );
        // Cet écran n'écrit rien : le fichier des graines est inchangé, octet
        // pour octet.
        assert_eq!(
            std::fs::read(&chemin_graines).unwrap(),
            avant,
            "le fichier des graines a été réécrit par un écran de lecture seule"
        );
    }

    /// Une phrase à somme de contrôle fausse mais aux mots tous connus doit
    /// être **comparée**, pas refusée pour somme de contrôle : le candidat
    /// est lu par `parse_sans_controle` (voir l'en-tête du module), qui
    /// l'accepte. Le verdict affiché doit donc être [`ETAT_NE_CORRESPOND_PAS`]
    /// — la phrase diffère bien de celle enregistrée —, jamais le message de
    /// [`message_de_refus`] pour `MnemonicChecksum`, qui renverrait vers une
    /// case à cocher absente de cet écran.
    ///
    /// Un passage de `parse_sans_controle` à `parse`, ligne où le candidat
    /// est construit — « ce serait plus rigoureux de valider aussi ici » —
    /// casse ce test : le refus de somme de contrôle prendrait la place du
    /// verdict de comparaison, et casserait au passage la vérification d'une
    /// graine Electrum enregistrée par le contournement de `--sans-controle`.
    #[test]
    fn une_somme_de_controle_fausse_est_comparee_et_non_refusee() {
        let _verrou = serialiser();
        let dossier = tempfile::tempdir().unwrap();
        let (coffre, paths, id) = coffre_de_test(dossier.path());
        enregistrer_une_graine(&paths, &coffre, id);

        let mut verdict_lu = None;
        let Some(issue) = afficher_piloter_puis_fermer(coffre, paths, id, |fenetre| {
            let champ = controle(fenetre, ID_CHAMP_PHRASE);
            let verdict = controle(fenetre, ID_ETIQUETTE_VERDICT);
            if champ.is_null() || verdict.is_null() {
                return;
            }
            saisir(champ, PHRASE_SOMME_FAUSSE);
            presser_verifier(fenetre);
            verdict_lu = Some(texte(verdict));
        }) else {
            return;
        };

        assert_eq!(
            verdict_lu.as_deref(),
            Some(ETAT_NE_CORRESPOND_PAS),
            "une somme de contrôle fausse doit être comparée, pas refusée"
        );
        assert_eq!(
            issue.as_ref().map_err(|e| e.to_string()),
            Ok(&true),
            "la comparaison a bien eu lieu"
        );
    }

    /// « Vérifier » sur un champ vide reproche la saisie vide, sans rendre de
    /// verdict — et ne compte donc pas pour une comparaison.
    #[test]
    fn un_champ_vide_est_signale_et_ne_compte_pas_pour_une_comparaison() {
        let _verrou = serialiser();
        let dossier = tempfile::tempdir().unwrap();
        let (coffre, paths, id) = coffre_de_test(dossier.path());
        enregistrer_une_graine(&paths, &coffre, id);

        let mut verdict_lu = None;
        let Some(issue) = afficher_piloter_puis_fermer(coffre, paths, id, |fenetre| {
            let verdict = controle(fenetre, ID_ETIQUETTE_VERDICT);
            if verdict.is_null() {
                return;
            }
            presser_verifier(fenetre);
            verdict_lu = Some(texte(verdict));
        }) else {
            return;
        };

        assert_eq!(verdict_lu.as_deref(), Some(ETAT_SAISIE_VIDE));
        assert_eq!(
            issue.as_ref().map_err(|e| e.to_string()),
            Ok(&false),
            "un champ vide n'est pas une comparaison"
        );
    }

    /// Aucune graine enregistrée : la fenêtre s'ouvre quand même — elle le
    /// dit d'emblée et ferme la saisie — plutôt que d'échouer sèchement, et
    /// rend `Ok(false)` puisque aucune comparaison n'a pu avoir lieu.
    #[test]
    fn sans_graine_enregistree_la_fenetre_le_dit_et_ferme_la_saisie() {
        let _verrou = serialiser();
        let dossier = tempfile::tempdir().unwrap();
        let (coffre, paths, id) = coffre_de_test(dossier.path());
        assert!(
            !paths.wallet_seeds().exists(),
            "aucune graine ne doit préexister"
        );

        let mut constats = Vec::new();
        let Some(issue) = afficher_piloter_puis_fermer(coffre, paths, id, |fenetre| {
            let champ = controle(fenetre, ID_CHAMP_PHRASE);
            let verdict = controle(fenetre, ID_ETIQUETTE_VERDICT);
            if champ.is_null() || verdict.is_null() {
                constats.push(("contrôles introuvables".to_owned(), String::new()));
                return;
            }
            constats.push((texte(verdict), ETAT_AUCUNE_GRAINE.to_owned()));
            // SAFETY: `champ` est un contrôle valide de cette fenêtre.
            let actif = unsafe { IsWindowEnabled(champ) != 0 };
            constats.push((actif.to_string(), false.to_string()));
            // Et Entrée, que la boucle de messages traduit en « Vérifier »
            // malgré le champ désactivé, ne remplace pas ce message par une
            // demande de saisie.
            presser_verifier(fenetre);
            constats.push((texte(verdict), ETAT_AUCUNE_GRAINE.to_owned()));
        }) else {
            return;
        };

        for (obtenu, attendu) in constats {
            assert_eq!(obtenu, attendu);
        }
        assert_eq!(
            issue.as_ref().map_err(|e| e.to_string()),
            Ok(&false),
            "sans graine, aucune comparaison n'a pu avoir lieu"
        );
    }

    /// Fermeture pendant la saisie, sans jamais presser « Vérifier » :
    /// `Ok(false)`, et rien n'a été écrit.
    #[test]
    fn une_fermeture_pendant_la_saisie_ne_compare_rien() {
        let _verrou = serialiser();
        let dossier = tempfile::tempdir().unwrap();
        let (coffre, paths, id) = coffre_de_test(dossier.path());
        enregistrer_une_graine(&paths, &coffre, id);
        let chemin_graines = paths.wallet_seeds();
        let avant = std::fs::read(&chemin_graines).unwrap();

        let Some(issue) = afficher_piloter_puis_fermer(coffre, paths, id, |fenetre| {
            let champ = controle(fenetre, ID_CHAMP_PHRASE);
            if !champ.is_null() {
                saisir(champ, PHRASE_ENREGISTREE);
            }
        }) else {
            return;
        };

        assert_eq!(
            issue.as_ref().map_err(|e| e.to_string()),
            Ok(&false),
            "une fenêtre refermée sans verdict n'a rien comparé"
        );
        assert_eq!(std::fs::read(&chemin_graines).unwrap(), avant);
    }
}
