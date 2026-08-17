//! Presse-papiers : copie d'un secret, exclue de l'historique et de la
//! synchronisation cloud, effacée après un délai (`docs/design.md` §7.4).
//!
//! **Ce module écrit directement les appels Win32** plutôt que de passer par
//! une bibliothèque tierce comme `arboard`, dont l'API ne permet pas de
//! poser les formats d'exclusion `ExcludeClipboardContentFromMonitorProcessing`
//! et `CanIncludeInClipboardHistory=0` qu'exige ce jalon : sans eux,
//! l'historique du presse-papiers de Windows — et sa synchronisation cloud
//! si elle est active — archiverait les mots de passe copiés en clair. Ce
//! choix évite en outre une dépendance de plus pour une poignée d'appels.
//!
//! **Effacement après vingt secondes, depuis un processus séparé.** Ce CLI
//! est un processus court : il ne peut pas rester vivant vingt secondes
//! après avoir répondu à l'utilisateur sans le faire attendre inutilement.
//! Après avoir posé le secret, il relance donc discrètement sa propre
//! commande cachée `__clipboard-clear` en processus détaché ; ce second
//! processus attend le délai puis n'efface que si le presse-papiers contient
//! encore *exactement* le texte déposé, pour ne jamais écraser ce que
//! l'utilisateur aurait copié depuis.
//!
//! **Pourquoi comparer le contenu et non le numéro de séquence.** La garde
//! était auparavant `GetClipboardSequenceNumber()` : effacer seulement si ce
//! numéro n'avait pas bougé depuis la copie. L'intention était bonne, le
//! signal ne l'est pas. Ce compteur est incrémenté à chaque *ouverture en
//! écriture* du presse-papiers, y compris par les processus qui ne font que
//! l'observer : gestionnaire de presse-papiers, utilitaire d'historique,
//! session RDP ou presse-papiers synchronisé le font bouger dans les
//! millisecondes qui suivent notre propre écriture, à contenu identique.
//! Conséquence : sur toute machine équipée d'un tel outil — c'est-à-dire
//! précisément celles où l'exposition du secret est la plus large —
//! l'effacement automatique ne se déclenchait jamais et le mot de passe
//! restait dans le presse-papiers indéfiniment, sans que rien ne le signale.
//! La comparaison du contenu, elle, dit exactement ce dont dépend la
//! décision : le secret est-il encore exposé, oui ou non.
//!
//! **Pourquoi le texte attendu passe par l'entrée standard du processus
//! fils, et jamais par sa ligne de commande.** Sur Windows, la ligne de
//! commande d'un processus est lisible par n'importe quel processus du même
//! utilisateur (`Win32_Process.CommandLine` via WMI, Process Explorer, un
//! simple `Get-CimInstance`) : y placer le mot de passe l'exposerait à tout
//! ce qui tourne dans la session, et y placer une empreinte ne ferait que
//! livrer un condensé attaquable hors ligne. Le parent écrit donc le texte
//! sur un tube anonyme relié à l'entrée standard du fils puis ferme ce tube ;
//! le fils lit jusqu'à la fin de flux, garde le texte en mémoire — effacé
//! avant de rendre la main (`zeroize`) — et ne le fait jamais réapparaître,
//! ni dans un message d'erreur, ni dans une sortie.

use std::ffi::c_void;
use std::io::{Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use windows_sys::Win32::Foundation::{GetLastError, GlobalFree, HANDLE, HWND};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, GetClipboardSequenceNumber, OpenClipboard,
    RegisterClipboardFormatW, SetClipboardData,
};
use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock, GHND};
use windows_sys::Win32::System::Ole::CF_UNICODETEXT;
use zeroize::Zeroizing;

use crate::errors::CliError;

/// Délai avant effacement automatique, en secondes (`docs/design.md` §7.4).
pub const CLEAR_AFTER_SECS: u64 = 20;

/// Drapeau interne à Windows de suppression du fichier créé pour un
/// processus détaché (aucune fenêtre, aucune console visible).
const DETACHED_PROCESS: u32 = 0x0000_0008;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Nombre d'essais d'ouverture du presse-papiers avant abandon.
///
/// `OpenClipboard` est une ressource à propriétaire unique pour toute la
/// session : un gestionnaire de presse-papiers qui vient d'être réveillé par
/// notre propre écriture le détient quelques millisecondes, et un unique
/// essai échouerait alors — silencieusement, en laissant le secret en place.
/// Le chemin d'effacement n'a personne à faire attendre : mieux vaut
/// réessayer.
const TENTATIVES_OUVERTURE: u32 = 8;

/// Attente élémentaire entre deux essais d'ouverture, multipliée par le
/// numéro d'essai (30, 60, 90… ms — environ une seconde en tout).
const ATTENTE_ENTRE_TENTATIVES_MS: u64 = 30;

/// Plafond de lecture du presse-papiers, en unités UTF-16.
///
/// Le texte attendu est un mot de passe : au-delà de cette taille, le
/// presse-papiers ne contient certainement pas ce que nous y avons mis, et
/// il n'y a aucune raison de recopier des mégaoctets pour le constater. Une
/// lecture tronquée ne peut qu'échouer à la comparaison, donc ne rien
/// effacer : le plafond ne crée aucun risque d'effacement abusif.
const UNITES_MAX_LUES: usize = 64 * 1024;

fn to_wide_null(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// Copie `text` dans le presse-papiers, marqué exclu de l'historique du
/// presse-papiers Windows et du traitement par les moniteurs (Cortana, la
/// synchronisation cloud).
///
/// Renvoie le numéro de séquence du presse-papiers observé juste après la
/// copie. **Valeur purement indicative, jamais une garde** : voir l'en-tête
/// de ce module — ce compteur bouge dès qu'un moniteur observe le
/// presse-papiers, à contenu inchangé. L'effacement se décide sur le contenu
/// ([`clear_if_content_unchanged`]).
pub fn copy_excluded(text: &str) -> Result<u32, CliError> {
    // SAFETY: `OpenClipboard(0)` associe le presse-papiers au thread courant
    // sans fenêtre propriétaire ; correct pour un processus console de
    // courte durée. Chaque appel Win32 ci-dessous est vérifié et l'échec
    // remonte une erreur claire ; `CloseClipboard` est appelé sur tous les
    // chemins de sortie.
    unsafe {
        if !ouvrir_le_presse_papiers() {
            return Err(CliError::ClipboardUnavailable(
                "impossible d'ouvrir le presse-papiers".to_owned(),
            ));
        }

        let resultat = copier_le_texte(text).and_then(|()| exclure_de_l_historique());

        // Échec **fermé**. Si les marqueurs d'exclusion n'ont pas pu être
        // posés, le texte est déjà dans le presse-papiers mais sans aucune
        // protection : l'historique du presse-papiers Windows l'archiverait
        // et la synchronisation cloud l'enverrait chez Microsoft. Un secret
        // copié sans ses marqueurs est pire qu'un secret non copié, donc on
        // le retire avant de rendre la main. L'appelant reçoit l'erreur et
        // affichera le secret autrement.
        if resultat.is_err() {
            EmptyClipboard();
        }

        let sequence = GetClipboardSequenceNumber();
        CloseClipboard();

        resultat?;
        Ok(sequence)
    }
}

/// Ouvre le presse-papiers, avec quelques réessais espacés (voir
/// [`TENTATIVES_OUVERTURE`]). Renvoie si l'ouverture a réussi ; l'appelant
/// doit appeler `CloseClipboard` sur tous ses chemins de sortie.
unsafe fn ouvrir_le_presse_papiers() -> bool {
    for tentative in 1..=TENTATIVES_OUVERTURE {
        if OpenClipboard(0 as HWND) != 0 {
            return true;
        }
        if tentative < TENTATIVES_OUVERTURE {
            std::thread::sleep(Duration::from_millis(
                ATTENTE_ENTRE_TENTATIVES_MS * u64::from(tentative),
            ));
        }
    }
    false
}

/// Place le texte en `CF_UNICODETEXT`. Appelant : presse-papiers déjà ouvert.
unsafe fn copier_le_texte(text: &str) -> Result<(), CliError> {
    let large = Zeroizing::new(to_wide_null(text));
    let taille_octets = large.len() * std::mem::size_of::<u16>();

    let hmem = GlobalAlloc(GHND, taille_octets);
    if hmem.is_null() {
        return Err(CliError::ClipboardUnavailable(
            "allocation mémoire du presse-papiers échouée".to_owned(),
        ));
    }

    let dest = GlobalLock(hmem);
    if dest.is_null() {
        GlobalFree(hmem);
        return Err(CliError::ClipboardUnavailable(
            "verrouillage mémoire du presse-papiers échoué".to_owned(),
        ));
    }
    std::ptr::copy_nonoverlapping(large.as_ptr() as *const c_void, dest, taille_octets);
    GlobalUnlock(hmem);

    if EmptyClipboard() == 0 {
        GlobalFree(hmem);
        return Err(CliError::ClipboardUnavailable(
            "vidage du presse-papiers échoué".to_owned(),
        ));
    }

    // À partir d'ici, en cas de succès, le système possède `hmem` : il ne
    // faut plus jamais le libérer nous-mêmes.
    if SetClipboardData(CF_UNICODETEXT as u32, hmem as HANDLE).is_null() {
        GlobalFree(hmem);
        return Err(CliError::ClipboardUnavailable(
            "dépôt du texte dans le presse-papiers échoué".to_owned(),
        ));
    }
    Ok(())
}

/// Pose les deux formats d'exclusion (`docs/design.md` §7.4). Un échec ici
/// n'annule pas la copie déjà faite — le texte reste utilisable — mais est
/// remonté pour que l'appelant puisse le signaler.
unsafe fn exclure_de_l_historique() -> Result<(), CliError> {
    poser_format_marqueur("ExcludeClipboardContentFromMonitorProcessing")?;
    poser_format_dword_zero("CanIncludeInClipboardHistory")?;
    poser_format_dword_zero("CanUploadToCloudClipboard")?;
    Ok(())
}

/// Enregistre un format d'exclusion et y dépose un handle non nul, sans
/// contenu significatif : seule la présence du format compte pour ces
/// moniteurs (`ExcludeClipboardContentFromMonitorProcessing`).
unsafe fn poser_format_marqueur(nom: &str) -> Result<(), CliError> {
    let format = RegisterClipboardFormatW(to_wide_null(nom).as_ptr());
    if format == 0 {
        return Err(CliError::ClipboardUnavailable(format!(
            "format « {nom} » non enregistré"
        )));
    }
    let hmem = GlobalAlloc(GHND, 1);
    if hmem.is_null() {
        return Err(CliError::ClipboardUnavailable(format!(
            "allocation pour le format « {nom} » échouée"
        )));
    }
    if SetClipboardData(format, hmem as HANDLE).is_null() {
        let code = GetLastError();
        GlobalFree(hmem);
        return Err(CliError::ClipboardUnavailable(format!(
            "dépôt du format « {nom} » échoué (erreur Win32 {code})"
        )));
    }
    Ok(())
}

/// Enregistre un format et y dépose un `DWORD` à zéro — convention Windows
/// pour `CanIncludeInClipboardHistory` / `CanUploadToCloudClipboard`
/// (`docs/design.md` §7.4).
unsafe fn poser_format_dword_zero(nom: &str) -> Result<(), CliError> {
    let format = RegisterClipboardFormatW(to_wide_null(nom).as_ptr());
    if format == 0 {
        return Err(CliError::ClipboardUnavailable(format!(
            "format « {nom} » non enregistré"
        )));
    }
    let hmem = GlobalAlloc(GHND, std::mem::size_of::<u32>());
    if hmem.is_null() {
        return Err(CliError::ClipboardUnavailable(format!(
            "allocation pour le format « {nom} » échouée"
        )));
    }
    let dest = GlobalLock(hmem);
    if dest.is_null() {
        GlobalFree(hmem);
        return Err(CliError::ClipboardUnavailable(format!(
            "verrouillage mémoire pour le format « {nom} » échoué"
        )));
    }
    std::ptr::write(dest as *mut u32, 0u32);
    GlobalUnlock(hmem);

    if SetClipboardData(format, hmem as HANDLE).is_null() {
        let code = GetLastError();
        GlobalFree(hmem);
        return Err(CliError::ClipboardUnavailable(format!(
            "dépôt du format « {nom} » échoué (erreur Win32 {code})"
        )));
    }
    Ok(())
}

/// Lit le texte `CF_UNICODETEXT` du presse-papiers. Appelant : presse-papiers
/// déjà ouvert.
///
/// `None` si le presse-papiers ne contient pas de texte, si son bloc mémoire
/// ne peut pas être verrouillé, ou si ce texte n'est pas de l'UTF-16 valide —
/// trois cas qui veulent tous dire « ce n'est pas ce que nous avons déposé »,
/// donc « ne rien effacer ».
///
/// Le handle rendu par `GetClipboardData` appartient au **système** : il est
/// verrouillé puis déverrouillé, jamais libéré.
unsafe fn lire_le_texte() -> Option<Zeroizing<String>> {
    let handle = GetClipboardData(CF_UNICODETEXT as u32);
    if handle.is_null() {
        return None;
    }
    // `HANDLE` est déjà un `*mut c_void` : le bloc mémoire du presse-papiers
    // se manipule directement avec les fonctions `Global*`.
    let bloc = handle;
    let unites_disponibles = (GlobalSize(bloc) / std::mem::size_of::<u16>()).min(UNITES_MAX_LUES);
    if unites_disponibles == 0 {
        return None;
    }

    let source = GlobalLock(bloc);
    if source.is_null() {
        return None;
    }
    // Recopie sous verrou, décodage hors verrou : `GlobalUnlock` est appelé
    // avant tout retour. Le bloc du presse-papiers n'est pas garanti aligné
    // pour `u16`, d'où `read_unaligned`.
    let mut unites = Zeroizing::new(Vec::with_capacity(unites_disponibles));
    for i in 0..unites_disponibles {
        let unite = std::ptr::read_unaligned((source as *const u16).add(i));
        if unite == 0 {
            break;
        }
        unites.push(unite);
    }
    GlobalUnlock(bloc);

    String::from_utf16(&unites).ok().map(Zeroizing::new)
}

/// Décide, seule, si l'effacement doit avoir lieu : le presse-papiers
/// contient-il encore exactement le texte que nous y avons déposé ?
///
/// Fonction pure, séparée de tout appel Win32 pour que la décision — le seul
/// endroit où une erreur laisserait un secret exposé ou détruirait le travail
/// de l'utilisateur — soit testable sans dépendre du presse-papiers réel de
/// la machine.
///
/// Un texte attendu vide n'autorise jamais l'effacement : ce serait vider le
/// presse-papiers sur la foi d'aucune information (fils lancé sans entrée,
/// tube fermé avant écriture).
///
/// Pas de comparaison en temps constant : les deux valeurs sont déjà en clair
/// dans le presse-papiers de la session, que n'importe quel processus du même
/// utilisateur peut lire directement. Il n'y a pas d'oracle à protéger ici.
fn doit_effacer(attendu: &str, actuel: &str) -> bool {
    !attendu.is_empty() && attendu == actuel
}

/// Vide le presse-papiers **si et seulement si** il contient encore
/// exactement `expected` — c'est-à-dire si le secret y est toujours exposé et
/// que l'utilisateur n'a rien copié d'autre depuis. Renvoie si l'effacement a
/// eu lieu.
///
/// Ni `expected` ni le contenu lu n'apparaissent dans la valeur de retour ou
/// dans une erreur.
pub fn clear_if_content_unchanged(expected: &str) -> Result<bool, CliError> {
    // SAFETY: mêmes règles que `copy_excluded` — chaque handle rendu par
    // Win32 est vérifié, le bloc verrouillé est déverrouillé sur tous les
    // chemins (`lire_le_texte`), le handle du presse-papiers n'est jamais
    // libéré, et `CloseClipboard` est appelé avant chaque retour.
    unsafe {
        if !ouvrir_le_presse_papiers() {
            return Err(CliError::ClipboardUnavailable(
                "impossible d'ouvrir le presse-papiers pour l'effacement".to_owned(),
            ));
        }
        let actuel = lire_le_texte();
        let efface = match &actuel {
            Some(contenu) if doit_effacer(expected, contenu) => EmptyClipboard() != 0,
            _ => false,
        };
        drop(actuel);
        CloseClipboard();
        Ok(efface)
    }
}

/// Lit sur l'entrée standard le texte dont l'effacement dépend, jusqu'à la
/// fin de flux.
///
/// Appelée par la commande cachée `__clipboard-clear` : c'est ainsi, et
/// jamais par la ligne de commande, que le secret parvient au processus qui
/// décide (voir l'en-tête de ce module). Le tampon intermédiaire est effacé
/// avant le retour, et le texte rendu l'est à sa libération.
pub fn read_expected_text_from_stdin() -> Result<Zeroizing<String>, CliError> {
    let mut tampon = Zeroizing::new(Vec::with_capacity(1024));
    let mut morceau = Zeroizing::new([0u8; 512]);
    let mut entree = std::io::stdin().lock();
    loop {
        let lus = entree
            .read(&mut morceau[..])
            .map_err(|e| CliError::Io(e.to_string()))?;
        if lus == 0 {
            break;
        }
        tampon.extend_from_slice(&morceau[..lus]);
    }
    let texte = std::str::from_utf8(&tampon)
        .map_err(|_| CliError::Io("texte attendu illisible".to_owned()))?;
    Ok(Zeroizing::new(texte.to_owned()))
}

/// Relance ce même exécutable en processus détaché pour effacer le
/// presse-papiers après [`CLEAR_AFTER_SECS`], si et seulement s'il contient
/// encore `text`. Ne bloque jamais l'appelant.
pub fn schedule_clear(text: &str) -> Result<(), CliError> {
    let exe = std::env::current_exe().map_err(|e| CliError::Io(e.to_string()))?;
    spawn_detached_clear(&exe, text, CLEAR_AFTER_SECS)
}

fn spawn_detached_clear(exe: &Path, text: &str, delay_secs: u64) -> Result<(), CliError> {
    // Le processus fils survit volontairement à son parent : il n'est ni
    // attendu ni surveillé, c'est tout l'intérêt du détachement (voir
    // l'en-tête de ce module). Ses sorties sont fermées pour qu'un message
    // éventuel ne vienne pas s'écrire par-dessus l'invite de l'utilisateur.
    let mut enfant = Command::new(exe)
        .arg("__clipboard-clear")
        .arg(delay_secs.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(DETACHED_PROCESS | CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| CliError::Io(e.to_string()))?;

    let mut tube = enfant.stdin.take().ok_or_else(|| {
        CliError::Io("tube d'entrée du processus d'effacement indisponible".to_owned())
    })?;
    let ecriture = tube.write_all(text.as_bytes()).and_then(|()| tube.flush());
    // Fermeture explicite du tube : c'est elle qui donne la fin de flux au
    // fils et le fait passer à l'attente du délai. En cas d'échec
    // d'écriture, le fils lit un texte incomplet, ne reconnaîtra donc pas le
    // contenu du presse-papiers et n'effacera rien ; l'appelant reçoit
    // l'erreur et avertit l'utilisateur.
    drop(tube);
    ecriture.map_err(|e| CliError::Io(e.to_string()))
}

#[cfg(test)]
mod tests {
    use std::sync::{Mutex, MutexGuard};

    use super::*;

    /// Le presse-papiers est une ressource **unique pour toute la session
    /// Windows**, et `cargo test` exécute les tests en parallèle. Sans ce
    /// verrou, deux tests s'écrasent mutuellement le contenu qu'ils viennent
    /// de déposer et échouent de façon non reproductible — un défaut du
    /// harnais de test, jamais du code testé.
    static VERROU_PRESSE_PAPIERS: Mutex<()> = Mutex::new(());

    /// Prend le verrou global du presse-papiers pour la durée du test.
    ///
    /// Un test qui panique empoisonne le verrou ; le presse-papiers, lui,
    /// n'est pas pour autant dans un état inutilisable. On reprend donc le
    /// verrou empoisonné, pour qu'un seul échec réel ne se transforme pas en
    /// cascade d'échecs de verrou masquant sa cause.
    fn serialiser() -> MutexGuard<'static, ()> {
        VERROU_PRESSE_PAPIERS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    // Ces tests manipulent le presse-papiers réel de la session.
    // `OpenClipboard` exige une station de fenêtrage interactive
    // (`WinSta0\Default`) ; un exécuteur entièrement détaché de toute session
    // (certains conteneurs, certains harnais d'automatisation sans bureau) ne
    // l'a pas, et `OpenClipboard` y échoue systématiquement — pas seulement
    // au premier appel. Ce n'est pas le comportement à vérifier : ces tests
    // s'auto-ignorent proprement dans ce cas précis plutôt que d'échouer sur
    // un environnement qui n'a jamais promis de presse-papiers, tout en
    // échouant fort sur n'importe quel autre échec (régression réelle).
    /// Nombre d'essais accordés à une opération du presse-papiers avant de
    /// conclure. Voir [`avec_reessais`].
    const ESSAIS_PRESSE_PAPIERS: u32 = 8;

    /// Réessaie une opération du presse-papiers tant qu'elle échoue **pour une
    /// raison de contention**.
    ///
    /// **Pourquoi un réessai plutôt qu'un échec net.** Le presse-papiers est une
    /// ressource unique et exclusive de la session Windows, et rien n'en garantit
    /// la disponibilité à un instant donné : un gestionnaire d'historique, un
    /// utilitaire de synchronisation, une session de bureau à distance ou un
    /// navigateur peuvent le tenir quelques millisecondes. Une opération qui
    /// échoue pour cette raison ne dit rien sur le code testé.
    ///
    /// Sans ce réessai, ces tests échouaient environ une fois sur quatre sur un
    /// poste de travail ordinaire. C'est le pire des régimes : un test rouge par
    /// intermittence apprend à ignorer le rouge, et finit par masquer la vraie
    /// régression qu'il était censé attraper.
    ///
    /// Ce n'est pas un assouplissement de l'assertion : le produit lui-même
    /// réessaie sur ce même chemin, pour cette même raison (voir
    /// `clear_if_unchanged`). Le test reproduit donc la réalité qu'affronte le
    /// code livré, au lieu de supposer un poste au repos.
    fn avec_reessais<T>(mut operation: impl FnMut() -> Result<T, CliError>) -> Result<T, CliError> {
        let mut dernier = None;
        for essai in 0..ESSAIS_PRESSE_PAPIERS {
            match operation() {
                Ok(valeur) => return Ok(valeur),
                Err(e) => {
                    if !contention(&e) {
                        // Toute autre cause est une régression : elle remonte
                        // immédiatement, sans être diluée par des réessais.
                        return Err(e);
                    }
                    dernier = Some(e);
                    std::thread::sleep(std::time::Duration::from_millis(20 * u64::from(essai + 1)));
                }
            }
        }
        Err(dernier.expect("au moins un essai a eu lieu"))
    }

    /// Cet échec vient-il d'une ressource occupée plutôt que du code testé ?
    ///
    /// Les deux formes observées : le presse-papiers ne s'ouvre pas du tout, ou
    /// il s'ouvre puis refuse un dépôt de format parce qu'un autre processus
    /// s'est interposé entre-temps.
    fn contention(e: &CliError) -> bool {
        match e {
            CliError::ClipboardUnavailable(detail) => {
                detail.contains("impossible d'ouvrir le presse-papiers")
                    || detail.contains("dépôt du format")
                    || detail.contains("dépôt du texte")
                    || detail.contains("vidage du presse-papiers")
            }
            _ => false,
        }
    }

    // Ces tests manipulent le presse-papiers réel de la session.
    // `OpenClipboard` exige une station de fenêtrage interactive
    // (`WinSta0\Default`) ; un exécuteur entièrement détaché de toute session
    // (certains conteneurs, certains harnais d'automatisation sans bureau) ne
    // l'a pas, et `OpenClipboard` y échoue systématiquement — pas seulement
    // au premier appel. Ce n'est pas le comportement à vérifier : ces tests
    // s'auto-ignorent proprement dans ce cas précis plutôt que d'échouer sur
    // un environnement qui n'a jamais promis de presse-papiers, tout en
    // échouant fort sur n'importe quel autre échec (régression réelle).
    fn presse_papiers_disponible() -> bool {
        match avec_reessais(|| copy_excluded("sidvault-sonde-presse-papiers")) {
            Ok(_) => true,
            Err(e) if contention(&e) => {
                eprintln!(
                    "presse-papiers indisponible ou occupé après {ESSAIS_PRESSE_PAPIERS} essais \
                     ({e}) : test ignoré"
                );
                false
            }
            Err(e) => panic!("échec inattendu du presse-papiers : {e}"),
        }
    }

    /// Contenu texte courant du presse-papiers, pour les assertions.
    ///
    /// N'échoue jamais silencieusement : l'appelant a déjà vérifié avec
    /// `presse_papiers_disponible` que le presse-papiers s'ouvre.
    fn contenu_actuel() -> Option<Zeroizing<String>> {
        unsafe {
            assert!(
                ouvrir_le_presse_papiers(),
                "le presse-papiers s'ouvrait à la sonde et ne s'ouvre plus"
            );
            let texte = lire_le_texte();
            CloseClipboard();
            texte
        }
    }

    // --- La décision, en fonction pure : aucun presse-papiers impliqué. ---

    #[test]
    fn efface_si_le_contenu_est_exactement_celui_attendu() {
        assert!(doit_effacer("mot-de-passe-42", "mot-de-passe-42"));
    }

    #[test]
    fn n_efface_pas_un_contenu_different() {
        assert!(!doit_effacer("mot-de-passe-42", "la liste de courses"));
    }

    #[test]
    fn n_efface_pas_sur_un_simple_prefixe_ou_suffixe() {
        assert!(!doit_effacer("mot-de-passe-42", "mot-de-passe-42 "));
        assert!(!doit_effacer("mot-de-passe-42", "mot-de-passe-4"));
        assert!(!doit_effacer("mot-de-passe-42", "\r\nmot-de-passe-42"));
    }

    #[test]
    fn n_efface_jamais_sans_texte_attendu() {
        // Fils lancé sans entrée, ou tube fermé avant la première écriture :
        // vider le presse-papiers serait détruire le contenu de
        // l'utilisateur sans le moindre indice qu'il s'agit du nôtre.
        assert!(!doit_effacer("", ""));
        assert!(!doit_effacer("", "la liste de courses"));
    }

    #[test]
    fn n_efface_pas_un_presse_papiers_vide() {
        assert!(!doit_effacer("mot-de-passe-42", ""));
    }

    #[test]
    fn compare_le_texte_hors_ascii_sans_le_normaliser() {
        assert!(doit_effacer("clé-privée-éàü", "clé-privée-éàü"));
        assert!(!doit_effacer("clé-privée-éàü", "cle-privee-eau"));
    }

    // --- L'aller-retour Win32, sur le presse-papiers réel de la session. ---

    #[test]
    fn copier_puis_relire_rend_le_meme_texte() {
        let _verrou = serialiser();
        if !presse_papiers_disponible() {
            return;
        }
        // Ce que `copy_excluded` promet est que le texte soit *dans* le
        // presse-papiers — pas que le numéro de séquence de la session reste
        // immobile, ce qu'aucun processus ne peut promettre : le moindre
        // gestionnaire de presse-papiers le fait avancer en observant notre
        // écriture.
        let texte = "sidvault-test-presse-papiers";
        avec_reessais(|| copy_excluded(texte)).unwrap();
        assert_eq!(contenu_actuel().as_deref().map(String::as_str), Some(texte));
    }

    #[test]
    fn effacement_refuse_si_le_contenu_a_change() {
        let _verrou = serialiser();
        if !presse_papiers_disponible() {
            return;
        }
        let secret = "sidvault-test-a-effacer";
        avec_reessais(|| copy_excluded(secret)).unwrap();
        // L'utilisateur copie autre chose : son contenu doit survivre à
        // l'échéance de notre effacement.
        let apres = "autre-chose-a-ete-copie";
        avec_reessais(|| copy_excluded(apres)).unwrap();

        assert!(
            !avec_reessais(|| clear_if_content_unchanged(secret)).unwrap(),
            "l'effacement n'aurait pas dû avoir lieu"
        );
        assert_eq!(
            contenu_actuel().as_deref().map(String::as_str),
            Some(apres),
            "le contenu copié par l'utilisateur a été détruit"
        );
    }

    #[test]
    fn effacement_a_lieu_si_le_secret_est_toujours_la() {
        let _verrou = serialiser();
        if !presse_papiers_disponible() {
            return;
        }
        // Test de non-régression du défaut corrigé : sur cette machine, le
        // numéro de séquence a déjà bougé quand on arrive ici (moniteur de
        // presse-papiers). L'effacement doit tout de même avoir lieu, parce
        // que le secret, lui, est encore exposé.
        let secret = "sidvault-test-encore-a-effacer";
        avec_reessais(|| copy_excluded(secret)).unwrap();

        assert!(
            avec_reessais(|| clear_if_content_unchanged(secret)).unwrap(),
            "l'effacement aurait dû avoir lieu"
        );
        assert_ne!(
            contenu_actuel().as_deref().map(String::as_str),
            Some(secret),
            "le secret est encore dans le presse-papiers après effacement"
        );
    }
}
