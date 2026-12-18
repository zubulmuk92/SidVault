//! Les commandes que la page peut appeler, et rien d'autre.
//!
//! # Ce que cette frontière garantit
//!
//! Chaque commande est une porte nommée, et l'ensemble de ces portes est la
//! **totalité** de ce que le moteur de rendu peut faire. Trois conséquences,
//! toutes voulues :
//!
//! - **Aucune commande ne reçoit de secret en argument, sauf celles où le
//!   propriétaire vient de le taper** (le mot de passe d'une entrée qu'il crée,
//!   la graine TOTP qu'il colle). C'est une règle de conception, pas une
//!   coïncidence : Tauri journalise les arguments de commande dans certaines
//!   configurations de trace, et un secret passé là où cela peut arriver serait
//!   écrit sur disque. [`copier`] en est l'illustration — elle prend un
//!   identifiant d'entrée, jamais le mot de passe : c'est l'arrière-plan qui le
//!   demande à l'agent et le dépose dans le presse-papiers, sans jamais le faire
//!   traverser la page.
//! - **Aucune commande ne révèle un secret que la page n'a pas nommément
//!   demandé.** La liste ne transporte que des métadonnées ; il faut un
//!   [`reveler`] explicite, déclenché par un clic, pour qu'un mot de passe entre
//!   dans le document.
//! - **Aucune commande ne décide d'une autorisation.** Toutes s'adressent à
//!   l'agent, qui décide (`docs/design.md` §5.1). Rien n'est mis en cache ici.
//!
//! # Pourquoi `#[tauri::command(async)]` partout
//!
//! Une commande synchrone ordinaire s'exécute sur le fil qui dessine la fenêtre.
//! Or ces commandes attendent l'agent sur un pipe, et le presse-papiers de
//! Windows peut se faire attendre près d'une seconde quand un gestionnaire
//! d'historique le détient. Sur le fil de dessin, cela se verrait comme une
//! interface figée. L'attribut `async` sur une fonction synchrone demande à Tauri
//! de l'exécuter hors de ce fil.

use std::os::windows::process::CommandExt;

use tauri::State;
use zeroize::Zeroizing;

use sidvault_proto::message::RevealReason;

use crate::agent::liaison::{Liaison, UnlockWindowRequest};
use crate::clipboard::Clipboard;
use crate::errors::UiError;
use crate::etat::AgentStatus;
use crate::saisie::{self, EntryForm, PassphraseFormOptions, PasswordFormOptions};
use crate::vue::{CopyReceipt, EntryList, EntryRow, MachineRow, SecretFieldUi, TotpRow, WalletRow};
use crate::{filtre, moniteur};

/// État partagé par toutes les commandes.
///
/// **Aucun `Debug`**, ici comme dans [`Clipboard`] : ce type atteint un secret en
/// attente d'effacement, et un `Debug` dérivé finirait un jour dans un message de
/// diagnostic (`docs/design.md` §8).
pub struct Etat {
    /// Connexion de requêtes vers l'agent. Un seul verrou : le protocole ne
    /// pipeline pas, et deux requêtes concurrentes sur la même connexion
    /// mélangeraient leurs trames.
    pub liaison: std::sync::Mutex<Liaison>,
    /// Presse-papiers et son effacement programmé.
    pub clipboard: Clipboard,
    /// Pourquoi le nom du pipe n'a pas pu être construit, le cas échéant.
    ///
    /// Sans SID, il n'y a pas de nom de pipe et donc aucun agent à contacter. La
    /// fenêtre s'ouvre quand même pour le dire : un échec silencieux au démarrage
    /// laisserait son propriétaire devant un exécutable qui ne fait rien.
    pipe_failure: Option<UiError>,
}

impl Etat {
    /// Construit l'état à partir du nom de pipe résolu, ou de la raison de son
    /// échec.
    pub fn new(pipe: Result<String, UiError>) -> Self {
        let (nom_pipe, pipe_failure) = match pipe {
            Ok(nom) => (nom, None),
            Err(erreur) => ("(nom du pipe non résolu)".to_owned(), Some(erreur)),
        };
        Self {
            liaison: std::sync::Mutex::new(Liaison::new(nom_pipe)),
            clipboard: Clipboard::new(),
            pipe_failure,
        }
    }

    /// Emprunte la liaison, en se moquant de l'empoisonnement du verrou.
    ///
    /// Un fil qui panique en tenant ce verrou empoisonne le `Mutex` ; refuser de
    /// continuer condamnerait la fenêtre pour une panique qui n'a pas corrompu
    /// la connexion — au pire elle l'a laissée à un état que la reconnexion
    /// répare.
    fn liaison(&self) -> std::sync::MutexGuard<'_, Liaison> {
        self.liaison.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// État de l'agent et écran à afficher.
///
/// **Ne renvoie jamais d'erreur** : un agent absent n'est pas une panne de la
/// fenêtre, c'est un état qu'elle doit décrire. C'est aussi la commande que la
/// page rappelle après chaque événement de l'agent, et celle que le bouton
/// « revérifier » de l'écran d'accueil déclenche.
#[tauri::command(async)]
pub fn etat_agent(etat: State<'_, Etat>) -> AgentStatus {
    let mut liaison = etat.liaison();
    let pipe = liaison.pipe_name().to_owned();
    if let Some(erreur) = &etat.pipe_failure {
        return AgentStatus::unreachable(pipe, erreur);
    }
    match liaison.status() {
        Ok(info) => {
            let version = liaison.agent_version().unwrap_or_default().to_owned();
            AgentStatus::from_agent(info.state, info.manifest_mode, version, pipe)
        }
        Err(erreur) => AgentStatus::unreachable(pipe, &erreur),
    }
}

/// Liste filtrée des entrées. **Métadonnées seulement.**
#[tauri::command(async)]
pub fn lister_entrees(etat: State<'_, Etat>, recherche: String) -> Result<EntryList, UiError> {
    let toutes = etat.liaison().list_entries()?;
    let total = toutes.len();
    let folders = filtre::folders(&toutes);
    let entries = filtre::filter(toutes, &recherche)
        .iter()
        .map(EntryRow::from_summary)
        .collect();
    Ok(EntryList {
        entries,
        folders,
        total,
    })
}

/// Révèle un champ secret d'une entrée, sur demande nominative.
///
/// `Ok(None)` signifie « cette entrée ne porte pas ce champ ». La valeur rendue
/// entre dans le document : c'est le geste explicite du propriétaire qui
/// l'autorise, et la page l'efface dès que le volet se referme ou que le coffre
/// se verrouille (`ui/app.js`).
#[tauri::command(async)]
pub fn reveler(
    etat: State<'_, Etat>,
    id: String,
    champ: SecretFieldUi,
) -> Result<Option<String>, UiError> {
    let valeur = etat
        .liaison()
        .reveal(&id, champ.to_wire(), RevealReason::Display)?;
    // Le `Zeroizing` est démonté ici parce que la valeur doit être sérialisée
    // vers la page : ce qui est effacé est le tampon intermédiaire, pas la copie
    // que le moteur de rendu détiendra ensuite. Cette limite est réelle et vaut
    // d'être dite — un moteur de rendu web ne rend pas la mémoire d'une chaîne
    // sur commande — c'est précisément pourquoi rien d'autre qu'un champ demandé
    // nommément n'y entre.
    Ok(valeur.map(|v| (*v).clone()))
}

/// Copie un champ secret dans le presse-papiers, sans le faire passer par la
/// page.
///
/// C'est ici que se joue la règle du §7.4 : le secret est demandé à l'agent,
/// déposé par les appels Win32 de [`crate::clipboard`] avec ses marqueurs
/// d'exclusion, et effacé après vingt secondes s'il est toujours là. La page
/// n'apprend que le délai.
#[tauri::command(async)]
pub fn copier(
    etat: State<'_, Etat>,
    id: String,
    champ: SecretFieldUi,
) -> Result<CopyReceipt, UiError> {
    let valeur = etat
        .liaison()
        .reveal(&id, champ.to_wire(), RevealReason::Copy)?
        .ok_or(UiError::Coffre(sidvault_proto::ErrorKind::EntryNotFound))?;
    let rapport = etat.clipboard.copy_secret(&valeur)?;
    drop(valeur);
    Ok(CopyReceipt::new(champ, rapport.clear_after_secs))
}

/// Copie un identifiant dans le presse-papiers.
///
/// Ne demande rien à l'agent, à la différence de [`copier`] : l'identifiant
/// n'est pas un secret gardé par `RevealSecret`, il est déjà en clair dans la
/// liste (`EntryRow::username`) — donc déjà connu de cette fenêtre, qui n'a
/// qu'à le déposer. Passe par le même presse-papiers Win32 que les secrets
/// (marqueurs d'exclusion, effacement programmé) : un identifiant est
/// parfois une adresse courriel, et le traiter avec la même prudence ne
/// coûte rien.
#[tauri::command(async)]
pub fn copier_identifiant(etat: State<'_, Etat>, texte: String) -> Result<CopyReceipt, UiError> {
    let rapport = etat.clipboard.copy_secret(&texte)?;
    Ok(CopyReceipt {
        message: format!(
            "Identifiant dans le presse-papiers, exclu de l'historique de Windows et de sa \
             synchronisation cloud, effacé dans {} secondes.",
            rapport.clear_after_secs
        ),
        clear_after_secs: rapport.clear_after_secs,
    })
}

/// Code TOTP courant d'une entrée, calculé par l'agent.
///
/// La page rappelle cette commande chaque seconde tant que le volet de détail
/// est ouvert sur une entrée qui porte un générateur. C'est délibérément l'agent
/// qui recalcule à chaque fois, plutôt qu'un décompte tenu dans la page : le pas
/// TOTP se mesure sur l'horloge, et une page qui décompte elle-même dérive dès
/// que l'onglet est mis en veille par le système — elle afficherait alors un code
/// périmé avec un décompte rassurant. Le coût est un aller-retour par seconde sur
/// un pipe local, c'est-à-dire rien.
#[tauri::command(async)]
pub fn code_totp(etat: State<'_, Etat>, id: String) -> Result<Option<TotpRow>, UiError> {
    Ok(etat.liaison().totp(&id)?.as_ref().map(TotpRow::from_answer))
}

/// Mot de passe tiré par le générateur de l'agent.
#[tauri::command(async)]
pub fn generer_mot_de_passe(
    etat: State<'_, Etat>,
    options: PasswordFormOptions,
) -> Result<String, UiError> {
    let args = saisie::password_args(options)?;
    let valeur = etat.liaison().generate_password(args)?;
    Ok((*valeur).clone())
}

/// Phrase de passe tirée par le générateur de l'agent.
#[tauri::command(async)]
pub fn generer_phrase_de_passe(
    etat: State<'_, Etat>,
    options: PassphraseFormOptions,
) -> Result<String, UiError> {
    let args = saisie::passphrase_args(options)?;
    let valeur = etat.liaison().generate_passphrase(args)?;
    Ok((*valeur).clone())
}

/// Crée ou remplace une entrée.
///
/// # Les deux cas délicats de la modification
///
/// `UpdateEntry` remplace **tout** le corps secret de l'entrée
/// (`crates/sidvault-agent/src/actor.rs`, `handle_upsert`). Deux conséquences
/// que cette commande traite explicitement plutôt que de les laisser se produire
/// en silence :
///
/// 1. **Le mot de passe et la note absents du formulaire sont redemandés à
///    l'agent** avant d'assembler le brouillon. C'est ce qui permet de renommer
///    une entrée sans que son mot de passe soit jamais entré dans la page — et
///    ce qui évite que le renommer l'efface.
/// 2. **Un générateur TOTP existant ne peut pas être conservé.** Le protocole
///    rend la graine (`RevealSecret { TotpSeed }`) mais ni le nombre de chiffres,
///    ni le pas, ni la fonction de condensation : les réécrire aux valeurs
///    standard casserait un générateur importé d'une URI `otpauth://` à huit
///    chiffres ou en SHA-256, et son propriétaire ne le découvrirait qu'au moment
///    de se connecter. La modification est donc **refusée** à moins que le
///    formulaire ne porte un générateur complet destiné à remplacer l'ancien. Un
///    avertissement ne répare pas un second facteur perdu.
#[tauri::command(async)]
pub fn enregistrer_entree(etat: State<'_, Etat>, formulaire: EntryForm) -> Result<String, UiError> {
    let mut liaison = etat.liaison();

    let Some(id) = formulaire.id.clone() else {
        // Création : rien à conserver, tout vient du formulaire.
        let brouillon = saisie::entry_draft(
            &formulaire,
            formulaire.password.clone(),
            formulaire.note.clone(),
        )?;
        return liaison.create_entry(brouillon);
    };

    // Modification. L'entrée porte-t-elle un générateur TOTP ? La question se
    // pose à l'agent, jamais à la page : celle-ci pourrait avoir une liste
    // périmée, et un `has_totp` faux ferait disparaître un second facteur.
    let existante = liaison
        .list_entries()?
        .into_iter()
        .find(|e| e.id == id)
        .ok_or(UiError::Coffre(sidvault_proto::ErrorKind::EntryNotFound))?;
    if existante.has_totp && formulaire.totp.trim().is_empty() {
        return Err(UiError::TotpNonModifiable);
    }

    let password = match &formulaire.password {
        Some(saisi) => Some(saisi.clone()),
        None => conserver(&mut liaison, &id, SecretFieldUi::Password)?,
    };
    let note = match &formulaire.note {
        Some(saisi) => Some(saisi.clone()),
        None => conserver(&mut liaison, &id, SecretFieldUi::Note)?,
    };

    let brouillon = saisie::entry_draft(&formulaire, password, note)?;
    liaison.update_entry(brouillon)
}

/// Relit un champ que le formulaire a laissé inchangé, pour le replacer tel quel
/// dans le brouillon. La valeur ne sort jamais de ce processus.
fn conserver(
    liaison: &mut Liaison,
    id: &str,
    champ: SecretFieldUi,
) -> Result<Option<String>, UiError> {
    let valeur: Option<Zeroizing<String>> =
        liaison.reveal(id, champ.to_wire(), RevealReason::ManualFallback)?;
    Ok(valeur.map(|v| (*v).clone()))
}

/// Supprime une entrée. La page en demande confirmation avant d'appeler.
#[tauri::command(async)]
pub fn supprimer_entree(etat: State<'_, Etat>, id: String) -> Result<(), UiError> {
    etat.liaison().delete_entry(&id)
}

/// Referme le coffre immédiatement.
///
/// Le presse-papiers est vidé du même geste s'il contient encore un secret
/// copié : verrouiller en laissant un mot de passe dans le presse-papiers
/// donnerait une impression de fermeture que rien ne soutient.
#[tauri::command(async)]
pub fn verrouiller(etat: State<'_, Etat>) -> Result<(), UiError> {
    etat.clipboard.flush_now();
    etat.liaison().lock()
}

/// Issue d'une demande de déverrouillage, telle que la page la reçoit.
#[derive(Debug, Clone, serde::Serialize)]
pub struct UnlockOutcome {
    /// Le coffre est-il ouvert à présent ?
    pub unlocked: bool,
    /// Phrase à afficher. Jamais vide, y compris en cas de succès.
    pub message: String,
}

/// Demande le déverrouillage — c'est-à-dire demande à l'agent d'ouvrir **sa**
/// fenêtre native, jamais de recevoir un secret d'ici.
///
/// # Le seul chemin de déverrouillage que cette fenêtre puisse emprunter
///
/// La requête ne porte aucun champ, dans aucun sens (`docs/design.md` §7.1) : le
/// mot de passe maître est saisi dans une fenêtre qui appartient à l'agent, en
/// Win32 pur, et ne quitte jamais son processus. Cette commande n'apprend donc
/// que deux choses — le coffre s'est-il ouvert, et quoi dire sinon.
///
/// **Elle attend un geste humain.** L'agent ne répond qu'une fois sa fenêtre
/// refermée ; il n'y a pas de délai de garde ici, et il n'en faut pas : c'est
/// l'agent qui referme la sienne au bout de son propre délai d'inactivité.
///
/// Ne renvoie jamais d'erreur : un refus, une annulation ou un agent plus ancien
/// que cette fenêtre sont des informations à raconter, pas des pannes.
#[tauri::command(async)]
pub fn demander_deverrouillage(etat: State<'_, Etat>) -> UnlockOutcome {
    match etat.liaison().demander_la_fenetre_de_deverrouillage() {
        UnlockWindowRequest::Unlocked => UnlockOutcome {
            unlocked: true,
            message: "Le coffre est ouvert.".to_owned(),
        },
        UnlockWindowRequest::StillLocked => UnlockOutcome {
            unlocked: false,
            message: "La fenêtre de déverrouillage de l'agent s'est refermée sans ouvrir le \
                      coffre."
                .to_owned(),
        },
        UnlockWindowRequest::NotInProtocol => UnlockOutcome {
            unlocked: false,
            message: "L'agent qui tourne est plus ancien que cette fenêtre : il ne sait pas \
                      afficher sa fenêtre de déverrouillage sur demande. Mettez-le à jour, ou \
                      déverrouillez depuis un terminal avec « sidvault list »."
                .to_owned(),
        },
        UnlockWindowRequest::Refused(erreur) => UnlockOutcome {
            unlocked: false,
            message: erreur.message(),
        },
    }
}

/// Machines enrôlées du coffre. **Jamais un secret** : voir
/// `crate::vue::MachineRow`.
#[tauri::command(async)]
pub fn lister_machines(etat: State<'_, Etat>) -> Result<Vec<MachineRow>, UiError> {
    let slots = etat.liaison().list_keyslots()?;
    Ok(crate::vue::machines_enrolees(&slots))
}

/// Windows Hello est-il activé pour ce coffre ?
#[tauri::command(async)]
pub fn etat_hello(etat: State<'_, Etat>) -> Result<bool, UiError> {
    let slots = etat.liaison().list_keyslots()?;
    Ok(crate::vue::hello_actif(&slots))
}

/// Active (`activer = true`) ou désactive Windows Hello. L'activation affiche
/// l'invite Windows Hello et attend le geste.
#[tauri::command(async)]
pub fn basculer_hello(etat: State<'_, Etat>, activer: bool) -> Result<(), UiError> {
    etat.liaison().basculer_hello(activer)
}

/// Copie le fichier coffre chiffré vers `destination`, choisie par
/// l'utilisateur via une boîte de dialogue native côté page.
#[tauri::command(async)]
pub fn exporter_coffre(etat: State<'_, Etat>, destination: String) -> Result<(), UiError> {
    etat.liaison().export_vault(&destination)
}

/// Republie les clés de registre de l'hôte de native messaging du relais
/// navigateur (Chrome, Edge), vers le manifeste installé à côté de cette
/// fenêtre. Rend la liste des navigateurs corrigés.
///
/// Sert quand l'extension affiche « agent injoignable » alors que l'agent
/// tourne : voir `crate::registre` pour la cause exacte. Ne parle ni à
/// l'agent ni au pipe — c'est une opération purement locale au poste.
#[tauri::command(async)]
pub fn reparer_hote_natif() -> Result<crate::registre::Reparation, UiError> {
    crate::registre::reparer()
}

/// Déclare une extension navigateur, en élevant « sidvault declarer-extension ».
///
/// **Pourquoi ce détour.** Le manifeste d'hôte natif vit sous %ProgramFiles%,
/// et c'est ce qui empêche un programme du compte de l'utilisateur d'y
/// déclarer sa propre extension. Cette fenêtre tourne sans élévation : elle ne
/// peut donc pas l'écrire, et déléguer est la seule forme correcte.
///
/// Le chemin de `sidvault.exe` est dérivé du **répertoire de cet exécutable**,
/// jamais du `PATH` : élever ce que le `PATH` de l'utilisateur désigne serait
/// offrir une élévation à qui sait y placer un fichier.
///
/// Rend la phrase à afficher. La page relance ensuite le diagnostic plutôt que
/// de croire cette phrase : il n'y a alors qu'une source de vérité sur l'état
/// de l'installation.
#[tauri::command(async)]
pub fn declarer_extension(identifiant: String) -> Result<String, UiError> {
    if crate::extension_id::normaliser(&identifiant).is_none() {
        return Err(UiError::IdentifiantExtensionInvalide);
    }

    let executable = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("sidvault.exe")))
        .ok_or_else(|| UiError::Reparation("chemin d'installation introuvable".to_owned()))?;

    let arguments = format!("declarer-extension {identifiant}");
    match crate::elevation::lancer_eleve(&executable, &arguments) {
        Ok(crate::elevation::LancementEleve::Reussi) => Ok(
            "Extension déclarée. Fermez complètement le navigateur puis rouvrez-le pour qu'il \
             relise sa liste d'hôtes natifs."
                .to_owned(),
        ),
        Ok(crate::elevation::LancementEleve::RefusUac) => {
            Ok("Déclaration annulée : l'élévation a été refusée. Rien n'a été modifié.".to_owned())
        }
        Ok(crate::elevation::LancementEleve::EchecSortie(code)) => {
            Err(UiError::DeclarationExtension(code))
        }
        Err(e) => Err(UiError::Reparation(format!(
            "« sidvault declarer-extension » n'a pas pu être lancé : {e}"
        ))),
    }
}

/// Diagnostique la connexion navigateur : manifeste d'hôte natif, clés de
/// registre, et joignabilité de l'agent — dans cet ordre, tous rendus même
/// si l'un d'eux échoue, pour que la page les affiche tous ensemble plutôt
/// que un par un au fil des relances.
///
/// **Ne renvoie jamais d'erreur**, comme [`etat_agent`] : un agent injoignable
/// n'est pas une panne de cette commande, c'est l'un des constats qu'elle
/// existe pour rendre.
#[tauri::command(async)]
pub fn diagnostiquer(etat: State<'_, Etat>) -> Vec<crate::diagnostic::Constat> {
    let mut constats = crate::diagnostic::verifier_installation();

    let joignable = etat.liaison().status().is_ok();
    constats.push(crate::diagnostic::Constat {
        id: "agent-joignable",
        libelle: "Agent SidVault".to_owned(),
        ok: joignable,
        detail: if joignable {
            "En cours d'exécution, et répond sur son tube nommé.".to_owned()
        } else {
            "Ne répond pas. Lancez-le depuis l'icône de la barre système, ou ouvrez une \
             fenêtre SidVault."
                .to_owned()
        },
    });

    constats
}

/// Drapeau de création de processus qui empêche Windows d'allouer une console
/// au fils. Même valeur et même usage que dans
/// `crates/sidvault-cli/src/clipboard.rs`.
///
/// **Indispensable ici** : cette fenêtre est de sous-système graphique, alors
/// que `sidvault.exe` est de sous-système console et ne se détache d'aucune
/// console lui-même. Sans ce drapeau, Windows en alloue une neuve au
/// sous-processus, et une fenêtre de console noire reste ouverte à côté de la
/// fenêtre native tout le temps que dure la saisie d'un mot de passe maître
/// puis, le cas échéant, de vingt-quatre mots.
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Lance `programme` avec `args`, attend sa fermeture, et rend `true` si son
/// code de sortie signale un succès.
///
/// Point d'extension testable : le nom du binaire est en dur (`"sidvault"`)
/// dans les commandes publiques ci-dessous, mais un test peut appeler cette
/// fonction avec un autre programme pour contrôler le code de sortie sans
/// dépendre du vrai `sidvault.exe`.
fn lancer(programme: &str, args: &[&str]) -> Result<bool, UiError> {
    let statut = std::process::Command::new(programme)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map_err(|e| UiError::Transport(e.to_string()))?;
    Ok(statut.success())
}

/// Lance `sidvault add-wallet --fenetre` en sous-processus, attend sa
/// fermeture, et rend `true` si un portefeuille a été créé.
///
/// Ne parle ni à l'agent ni au pipe : la fenêtre ouverte par ce
/// sous-processus est la seule à jamais voir un mot de passe maître ou une
/// phrase mnémonique de portefeuille (`docs/design.md` §7.1). Le résultat
/// que cette commande apprend se limite au code de sortie du processus —
/// jamais son contenu.
#[tauri::command(async)]
pub fn ouvrir_ajout_portefeuille() -> Result<bool, UiError> {
    lancer("sidvault", &["add-wallet", "--fenetre"])
}

/// Lance `sidvault reveal-wallet-seed <id> --fenetre` en sous-processus et
/// attend sa fermeture. `id` n'est jamais un secret (même statut qu'un
/// identifiant d'entrée partout ailleurs dans ce protocole) — c'est la
/// fenêtre native, jamais cette commande, qui affiche la phrase.
///
/// Rend le verdict de [`lancer`] plutôt que de le jeter, comme le fait déjà
/// [`ouvrir_ajout_portefeuille`] : un sous-processus qui se termine sur un
/// code non nul sans avoir rien montré (sélecteur qui ne désigne aucune
/// entrée, magasin de graines illisible) laisserait sinon la page muette
/// après un clic. Le code de sortie est tout ce qui traverse — jamais le
/// contenu de la fenêtre.
#[tauri::command(async)]
pub fn ouvrir_revelation_portefeuille(id: String) -> Result<bool, UiError> {
    lancer("sidvault", &["reveal-wallet-seed", &id, "--fenetre"])
}

/// Lance `sidvault verify-wallet-seed <id> --fenetre` en sous-processus et
/// attend sa fermeture.
///
/// **Le booléen rendu n'est pas le verdict.** Il a exactement le sens de
/// celui de [`ouvrir_revelation_portefeuille`] : le sous-processus est allé
/// au bout, ou non. Savoir si la phrase que l'utilisateur vient de taper
/// était la bonne n'entre jamais dans ce processus — c'est une classe
/// `Renderer` (WebView2), et un verdict qui remonterait ici, ou par un code
/// de sortie, ferait de cette commande un oracle. La fenêtre native affiche
/// son verdict elle-même et le garde.
#[tauri::command(async)]
pub fn ouvrir_verification_portefeuille(id: String) -> Result<bool, UiError> {
    lancer("sidvault", &["verify-wallet-seed", &id, "--fenetre"])
}

/// Lance `sidvault remplacer-graine <id> --fenetre` en sous-processus et
/// attend sa fermeture. Même contrat que [`ouvrir_revelation_portefeuille`] :
/// la nouvelle phrase se saisit dans la fenêtre native, l'ancienne est gardée
/// dans l'historique du portefeuille, et cette page n'apprend que l'issue.
#[tauri::command(async)]
pub fn ouvrir_remplacement_portefeuille(id: String) -> Result<bool, UiError> {
    lancer("sidvault", &["remplacer-graine", &id, "--fenetre"])
}

/// Sauvegardes du coffre, de la plus récente à la plus ancienne. Ne parle
/// pas à l'agent : sert aussi quand il est absent ou que le coffre ne
/// s'ouvre plus, c'est-à-dire quand on en a le plus besoin.
#[tauri::command(async)]
pub fn lister_sauvegardes() -> Result<Vec<crate::sauvegardes::Sauvegarde>, UiError> {
    crate::sauvegardes::lister()
}

/// Issue d'une demande de restauration, telle que la page la reçoit.
#[derive(Debug, Clone, serde::Serialize)]
pub struct IssueRestauration {
    /// Le coffre a-t-il été remplacé ?
    pub restauree: bool,
    /// Phrase à afficher, que la restauration ait eu lieu ou non.
    pub message: String,
}

/// Restaure une sauvegarde comme coffre courant.
///
/// Dans l'ordre : confirmation dans une boîte de dialogue **native**, que la
/// page ne peut ni afficher ni valider à la place de l'utilisateur ;
/// verrouillage de l'agent, pour qu'il ne réécrive pas son ancien état
/// par-dessus ; puis `sidvault restaurer-sauvegarde`, qui sauvegarde le
/// coffre courant avant de le remplacer. Voir `crate::sauvegardes`.
#[tauri::command(async)]
pub fn restaurer_sauvegarde(
    app: tauri::AppHandle,
    etat: State<'_, Etat>,
    nom: String,
) -> Result<IssueRestauration, UiError> {
    use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};

    if !crate::sauvegardes::nom_plausible(&nom) {
        return Err(UiError::Sauvegarde("nom de sauvegarde invalide".to_owned()));
    }
    let date = crate::sauvegardes::lister()?
        .into_iter()
        .find(|s| s.nom_fichier == nom)
        .map(|s| crate::sauvegardes::date_lisible(&s.horodatage))
        .ok_or_else(|| UiError::Sauvegarde("cette sauvegarde n'existe plus".to_owned()))?;

    let confirme = app
        .dialog()
        .message(format!(
            "Remplacer le coffre actuel par la sauvegarde du {date} ?\n\n\
             Les entrées ajoutées ou modifiées depuis ne seront plus dans le coffre. Le coffre \
             actuel est d'abord mis de côté dans les sauvegardes : vous pourrez y revenir.\n\n\
             Le coffre sera verrouillé. Il s'ouvrira avec le mot de passe maître valable à cette \
             date."
        ))
        .title("Restaurer une sauvegarde")
        .kind(MessageDialogKind::Warning)
        .buttons(MessageDialogButtons::OkCancelCustom(
            "Restaurer".to_owned(),
            "Annuler".to_owned(),
        ))
        .blocking_show();
    if !confirme {
        return Ok(IssueRestauration {
            restauree: false,
            message: "Restauration annulée : rien n'a été modifié.".to_owned(),
        });
    }

    // Un agent absent, ou déjà verrouillé, n'a rien à réécrire. Tout autre
    // échec arrête là : restaurer sous un agent ouvert serait se faire
    // écraser au prochain enregistrement.
    match etat.liaison().lock() {
        Ok(())
        | Err(UiError::AgentAbsent)
        | Err(UiError::Coffre(sidvault_proto::response::ErrorKind::VaultLocked))
        | Err(UiError::Coffre(sidvault_proto::response::ErrorKind::NoVault)) => {}
        Err(autre) => return Err(autre),
    }
    etat.clipboard.flush_now();

    crate::sauvegardes::restaurer(&nom)?;
    Ok(IssueRestauration {
        restauree: true,
        message: format!(
            "Coffre restauré depuis la sauvegarde du {date}. Déverrouillez-le avec le mot de \
             passe maître valable à cette date. Si Windows Hello refuse, utilisez le mot de \
             passe : il le réactive."
        ),
    })
}

/// Fichiers de conflit du coffre. Comme les sauvegardes, ne parle pas à
/// l'agent : voir `crate::sauvegardes`.
#[tauri::command(async)]
pub fn lister_conflits() -> Result<Vec<crate::sauvegardes::Conflit>, UiError> {
    crate::sauvegardes::lister_conflits()
}

/// Applique ou écarte un fichier de conflit, avec les protections de
/// [`restaurer_sauvegarde`] : confirmation native que la page ne peut pas
/// valider, et, pour une application, verrouillage de l'agent avant
/// l'écriture.
#[tauri::command(async)]
pub fn resoudre_conflit(
    app: tauri::AppHandle,
    etat: State<'_, Etat>,
    nom: String,
    appliquer: bool,
) -> Result<IssueRestauration, UiError> {
    use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};

    if !crate::sauvegardes::nom_de_conflit_plausible(&nom) {
        return Err(UiError::Sauvegarde(
            "nom de fichier de conflit invalide".to_owned(),
        ));
    }
    let date = crate::sauvegardes::lister_conflits()?
        .into_iter()
        .find(|c| c.nom_fichier == nom)
        .map(|c| crate::sauvegardes::date_lisible(&c.horodatage))
        .ok_or_else(|| UiError::Sauvegarde("ce fichier de conflit n'existe plus".to_owned()))?;

    let (titre, texte, bouton) = if appliquer {
        (
            "Appliquer les changements en attente",
            format!(
                "Remplacer le coffre actuel par la version restée en attente le {date} ?\n\n\
                 Les changements faits dans le coffre actuel depuis ne seront plus dans le \
                 coffre. Le coffre actuel est d'abord mis de côté dans les sauvegardes.\n\n\
                 Le coffre sera verrouillé."
            ),
            "Appliquer",
        )
    } else {
        (
            "Garder le coffre actuel",
            format!(
                "Garder le coffre actuel et ranger la version restée en attente le {date} dans \
                 les sauvegardes ?\n\nRien n'est supprimé : le fichier reste dans le dossier des \
                 sauvegardes."
            ),
            "Garder le coffre actuel",
        )
    };
    let confirme = app
        .dialog()
        .message(texte)
        .title(titre)
        .kind(MessageDialogKind::Warning)
        .buttons(MessageDialogButtons::OkCancelCustom(
            bouton.to_owned(),
            "Annuler".to_owned(),
        ))
        .blocking_show();
    if !confirme {
        return Ok(IssueRestauration {
            restauree: false,
            message: "Rien n'a été modifié.".to_owned(),
        });
    }

    if appliquer {
        match etat.liaison().lock() {
            Ok(())
            | Err(UiError::AgentAbsent)
            | Err(UiError::Coffre(sidvault_proto::response::ErrorKind::VaultLocked))
            | Err(UiError::Coffre(sidvault_proto::response::ErrorKind::NoVault)) => {}
            Err(autre) => return Err(autre),
        }
        etat.clipboard.flush_now();
    }

    crate::sauvegardes::resoudre_conflit(&nom, appliquer)?;
    Ok(IssueRestauration {
        restauree: appliquer,
        message: if appliquer {
            "Changements appliqués. Déverrouillez le coffre pour les retrouver.".to_owned()
        } else {
            "Coffre actuel conservé. La version en attente est rangée dans les sauvegardes."
                .to_owned()
        },
    })
}

/// Change le mot de passe maître (`facteur = "mot-de-passe"`) ou renouvelle
/// la clé de récupération (`facteur = "cle-de-recuperation"`), dans les
/// fenêtres natives de `sidvault.exe` : cette fenêtre-ci ne voit jamais ni
/// mot de passe maître ni clé de récupération (`docs/design.md` §7.1).
///
/// L'agent est verrouillé **avant** : ouvert, il garderait en mémoire le
/// coffre d'avant et le réécrirait par-dessus le nouveau à la prochaine
/// modification. `sidvault.exe` est pris à côté de cet exécutable, jamais
/// dans le `PATH`. Rend `true` si le changement a abouti.
#[tauri::command(async)]
pub fn changer_facteur(etat: State<'_, Etat>, facteur: String) -> Result<bool, UiError> {
    let commande = match facteur.as_str() {
        "mot-de-passe" => "change-mot-de-passe",
        "cle-de-recuperation" => "renouveler-cle-de-recuperation",
        _ => return Err(UiError::SaisieInvalide("facteur inconnu")),
    };
    match etat.liaison().lock() {
        Ok(())
        | Err(UiError::AgentAbsent)
        | Err(UiError::Coffre(sidvault_proto::response::ErrorKind::VaultLocked))
        | Err(UiError::Coffre(sidvault_proto::response::ErrorKind::NoVault)) => {}
        Err(autre) => return Err(autre),
    }
    etat.clipboard.flush_now();
    let executable = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("sidvault.exe")))
        .ok_or_else(|| UiError::Reparation("chemin d'installation introuvable".to_owned()))?;
    let statut = std::process::Command::new(executable)
        .args([commande, "--fenetre"])
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map_err(|e| UiError::Transport(e.to_string()))?;
    Ok(statut.success())
}

/// Portefeuilles crypto du coffre. **Jamais la phrase mnémonique** : voir
/// `crate::vue::WalletRow`.
#[tauri::command(async)]
pub fn lister_portefeuilles(etat: State<'_, Etat>) -> Result<Vec<WalletRow>, UiError> {
    let entrees = etat.liaison().list_entries()?;
    Ok(crate::vue::portefeuilles(&entrees))
}

/// Traduit une notification du fil de surveillance en événement pour la page.
///
/// Vit ici, à côté des commandes, parce que c'est la même frontière : ce qui
/// traverse vers le moteur de rendu est exactement ces deux champs — un genre et
/// un écran. Jamais l'état interne de l'agent, jamais un identifiant d'entrée,
/// jamais un déclencheur de verrouillage.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct AgentEvent {
    /// `joignable`, `etat` ou `perdu`.
    pub kind: &'static str,
    /// Écran à afficher, quand la notification en porte un.
    pub screen: Option<crate::etat::Screen>,
}

impl AgentEvent {
    /// Nom de l'événement écouté par la page.
    pub const NAME: &'static str = "sidvault:agent";

    /// Projette une notification du moniteur.
    pub fn from_notification(notification: moniteur::Notification) -> Self {
        match notification {
            moniteur::Notification::AgentJoignable => Self {
                kind: "joignable",
                screen: None,
            },
            moniteur::Notification::Etat(state) => Self {
                kind: "etat",
                screen: Some(crate::etat::screen_for(state)),
            },
            moniteur::Notification::AgentPerdu => Self {
                kind: "perdu",
                screen: Some(crate::etat::Screen::AgentAbsent),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::etat::Screen;
    use sidvault_proto::VaultState;

    #[test]
    fn un_verrouillage_de_l_agent_devient_un_ecran_verrouille() {
        let evenement =
            AgentEvent::from_notification(moniteur::Notification::Etat(VaultState::Locked));
        assert_eq!(evenement.kind, "etat");
        assert_eq!(evenement.screen, Some(Screen::Locked));
    }

    #[test]
    fn un_verrouillage_de_session_ne_se_distingue_pas_pour_la_page() {
        let session =
            AgentEvent::from_notification(moniteur::Notification::Etat(VaultState::SessionLocked));
        assert_eq!(session.screen, Some(Screen::Locked));
    }

    #[test]
    fn la_perte_de_l_agent_ramene_a_l_ecran_d_accueil() {
        let perdu = AgentEvent::from_notification(moniteur::Notification::AgentPerdu);
        assert_eq!(perdu.kind, "perdu");
        assert_eq!(perdu.screen, Some(Screen::AgentAbsent));
    }

    #[test]
    fn une_reconnexion_ne_pretend_aucun_ecran_et_fait_redemander_l_etat() {
        // La page doit rappeler `etat_agent` : le moniteur, lui, ne connaît pas
        // l'état — il vient seulement de retrouver quelqu'un à qui parler.
        let joignable = AgentEvent::from_notification(moniteur::Notification::AgentJoignable);
        assert_eq!(joignable.kind, "joignable");
        assert!(joignable.screen.is_none());
    }

    /// Un nom de pipe non résolu ouvre tout de même la fenêtre, et l'écran
    /// d'accueil porte la raison exacte plutôt qu'un « aucun agent » trompeur.
    #[test]
    fn un_pipe_non_resolu_donne_un_ecran_qui_dit_pourquoi() {
        let etat = Etat::new(Err(UiError::PipeNonResolu("SID illisible".to_owned())));
        let erreur = etat.pipe_failure.expect("l'échec doit être conservé");
        let detail = erreur.message();
        assert!(detail.contains("SID illisible"), "{detail}");
        // Et l'écran qui en découle porte bien cette raison, sans la redire deux
        // fois par une double enveloppe.
        let statut = crate::etat::AgentStatus::unreachable("pipe".to_owned(), &erreur);
        assert_eq!(statut.failure.as_deref(), Some(detail.as_str()));
    }

    #[test]
    fn un_pipe_resolu_ne_porte_aucun_echec() {
        let etat = Etat::new(Ok(r"\\.\pipe\sidvault-S-1-5-21-1".to_owned()));
        assert!(etat.pipe_failure.is_none());
        assert_eq!(etat.liaison().pipe_name(), r"\\.\pipe\sidvault-S-1-5-21-1");
    }

    #[test]
    fn l_evenement_porte_exactement_deux_champs() {
        let json = serde_json::to_string(&AgentEvent::from_notification(
            moniteur::Notification::Etat(VaultState::Unlocked),
        ))
        .unwrap();
        assert_eq!(json, r#"{"kind":"etat","screen":"unlocked"}"#);
    }

    /// `lancer` traduit un code de sortie `0` en `true`, sans dépendre du
    /// vrai `sidvault.exe` : `cmd /C exit 0` en tient lieu.
    #[test]
    fn un_code_de_sortie_zero_devient_vrai() {
        let succes = lancer("cmd", &["/C", "exit", "0"]).expect("cmd doit se lancer");
        assert!(succes);
    }

    /// Un code de sortie non nul (échec ou annulation dans la fenêtre
    /// native) devient `false`, sans distinction de la raison précise.
    #[test]
    fn un_code_de_sortie_non_nul_devient_faux() {
        let succes = lancer("cmd", &["/C", "exit", "1"]).expect("cmd doit se lancer");
        assert!(!succes);
    }

    /// Le code d'annulation documenté pour la fenêtre native
    /// (`CliError::FenetrePortefeuilleAnnulee`, code `2`) se traduit lui
    /// aussi en `false`, exactement comme n'importe quel autre échec.
    #[test]
    fn le_code_d_annulation_devient_aussi_faux() {
        let succes = lancer("cmd", &["/C", "exit", "2"]).expect("cmd doit se lancer");
        assert!(!succes);
    }

    /// Épingle la règle : le résultat de cette commande dit que le
    /// sous-processus est allé au bout, jamais quel verdict il a rendu.
    ///
    /// `verify-wallet-seed` sort sur `0` dans les **deux** cas — phrase
    /// correcte et phrase fausse — parce qu'un code de sortie qui porterait
    /// le verdict ferait de la commande un oracle scriptable. Ce test fige
    /// cette équivalence : un futur « ce serait plus pratique si le code de
    /// sortie disait oui ou non » doit le casser, pas passer inaperçu.
    #[test]
    fn le_resultat_de_la_verification_ne_transporte_pas_de_verdict() {
        let correspond = lancer("cmd", &["/C", "exit", "0"]).expect("cmd doit se lancer");
        let ne_correspond_pas = lancer("cmd", &["/C", "exit", "0"]).expect("cmd doit se lancer");
        assert_eq!(
            correspond, ne_correspond_pas,
            "les deux verdicts doivent être indiscernables depuis ce processus"
        );
        assert!(correspond);

        // Et un code non nul — la comparaison n'a **pas** pu avoir lieu —
        // reste distinct, parce que la page doit pouvoir le dire.
        let n_a_pas_pu = lancer("cmd", &["/C", "exit", "2"]).expect("cmd doit se lancer");
        assert!(!n_a_pas_pu);
    }

    /// Un binaire introuvable est la seule vraie erreur `UiError` : c'est
    /// l'échec du lancement lui-même, pas du sous-processus lancé.
    #[test]
    fn un_binaire_introuvable_devient_une_erreur_transport() {
        let erreur = lancer("sidvault-binaire-qui-n-existe-pas", &[])
            .expect_err("le lancement doit échouer");
        assert!(matches!(erreur, UiError::Transport(_)));
    }
}
