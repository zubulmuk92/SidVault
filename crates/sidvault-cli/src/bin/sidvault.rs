//! `sidvault` — client en ligne de commande de SidVault.
//!
//! Toute la logique vit dans la bibliothèque `sidvault_cli` ; ce binaire ne
//! fait que l'analyse des arguments, les invites terminal et l'affichage.
//!
//! # Deux transports, un seul affichage
//!
//! Quand un `sidvault-agent` tourne et détient déjà la clé de coffre, chaque
//! commande passe par lui : le mot de passe maître n'est alors tapé qu'une
//! fois par déverrouillage, plus une fois par commande. Sinon, le coffre est
//! ouvert par ce processus comme avant. Le choix est fait par
//! `sidvault_cli::agent::choisir`, qui rend aussi la phrase annonçant le mode
//! retenu — jamais de dégradation silencieuse (`docs/design.md` §4.3, §7.1).
//!
//! Les deux chemins convergent avant l'affichage : ils produisent les mêmes
//! types (`commands::list::EntrySummary`, `commands::show::ShownEntry`) et les
//! mêmes fonctions les rendent. La saisie interactive est également partagée
//! (`saisir_ajout`, `saisir_edition`) : seul le transport diffère.
//!
//! **`init`, `import` et les deux commandes de rotation restent toujours en
//! mode direct**, et ce n'est pas un oubli. `init` n'a aucun message à
//! envoyer : l'agent n'implémente pas `CreateVault` dans cette ossature
//! (`crates/sidvault-agent/src/lib.rs`), et la création de coffre est
//! explicitement laissée au CLI. `import` écrit un lot d'entrées d'un coup ; le
//! faire passer par le pipe le découperait en une requête et une réécriture
//! complète du fichier **par entrée**, là où une écriture directe unique est
//! plus simple et plus sûre — et l'aperçu, qui est le mode par défaut, n'a de
//! toute façon rien à écrire.
//!
//! `change-mot-de-passe` et `renouveler-cle-de-recuperation` sont directes pour
//! une raison de fond : changer le mot de passe maître **exige de détenir le
//! mot de passe maître**, ce qui est une capacité de classe `Terminal` que ce
//! binaire a déjà (`docs/design.md` §5.2 point 3, §7.1). Les router par l'agent
//! ajouterait des messages portant le mot de passe courant **et** le nouveau
//! dans le pipe, plus une clé de récupération neuve dans le sens du retour —
//! une surface de protocole à autoriser, versionner et auditer, pour aucun gain
//! actuel. La justification complète est en tête de
//! `sidvault_cli::commands::rotation`.
//!
//! **`lister-sauvegardes`, `restaurer-sauvegarde` et
//! `reinitialiser-mot-de-passe` sont directes pour la même famille de
//! raisons.** Les deux premières n'ont besoin d'aucun secret — elles
//! manipulent des fichiers, jamais une clé — et l'agent, qui ne relit le
//! fichier coffre qu'à son démarrage, détiendrait de toute façon un coffre
//! périmé après une restauration. `reinitialiser-mot-de-passe` porte une clé
//! de récupération, qui ouvre le coffre à elle seule
//! (`docs/design.md` §4.2) : exactement le genre de secret qu'aucun message
//! du protocole ne doit jamais transporter (`docs/design.md` §5.2 point 3).
//! Justification complète en tête de `sidvault_cli::commands::backup_restore`
//! et `sidvault_cli::commands::recovery_reset`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
#[cfg(feature = "devtest")]
use std::sync::Arc;

use clap::{Parser, Subcommand, ValueEnum};
use zeroize::Zeroizing;

use sidvault_cli::agent::session::AgentSession;
use sidvault_cli::commands::import::ImportFormat;
use sidvault_cli::commands::list::EntrySummary;
use sidvault_cli::commands::show::ShownEntry;
use sidvault_cli::entry_input::{EntryFields, WalletFields};
use sidvault_cli::errors::CliError;
use sidvault_cli::paths::VaultPaths;
use sidvault_cli::{
    agent, argon2_calib, atomic_write, clipboard, commands, elevation, master_password,
    recovery_kit, selector, terminal, time_fmt, vault_ops, wallet_window,
};
use sidvault_core::rng::OsRng;
use sidvault_core::vault::backup::{DEFAULT_MAX_AGE_MS, DEFAULT_MAX_COUNT};
use sidvault_core::{encode_recovery_key, parse_recovery_key};
use sidvault_proto::message::RevealReason;
use sidvault_proto::response::SecretField;

/// Miroir de [`ImportFormat`] portant les attributs `clap` : la séparation
/// entre bibliothèque et couche d'arguments (voir l'en-tête de ce fichier)
/// interdit à `sidvault_cli` de dépendre de la forme des invites de `clap`.
#[derive(Clone, Copy, ValueEnum)]
enum FormatImportArg {
    Bitwarden,
    #[value(name = "1password")]
    OnePassword,
    Keepass,
    Chrome,
    Generique,
}

impl From<FormatImportArg> for ImportFormat {
    fn from(a: FormatImportArg) -> Self {
        match a {
            FormatImportArg::Bitwarden => ImportFormat::Bitwarden,
            FormatImportArg::OnePassword => ImportFormat::OnePassword,
            FormatImportArg::Keepass => ImportFormat::KeePass,
            FormatImportArg::Chrome => ImportFormat::Chrome,
            FormatImportArg::Generique => ImportFormat::Generic,
        }
    }
}

/// Gestionnaire de mots de passe SidVault (jalon J2a).
#[derive(Parser)]
#[command(
    name = "sidvault",
    version,
    about = "Gestionnaire de mots de passe SidVault."
)]
struct Cli {
    /// Chemin du fichier coffre (défaut : %LOCALAPPDATA%\SidVault\vault.svault).
    ///
    /// Désigner un autre coffre que celui-là écarte le mode agent : l'agent
    /// résout le coffre qu'il sert par sa propre règle et aucun message du
    /// protocole ne porte de chemin de fichier.
    #[arg(long = "coffre", global = true)]
    coffre: Option<PathBuf>,

    /// Chemin du fichier-clé (défaut : à côté du coffre).
    #[arg(long = "fichier-cle", global = true)]
    fichier_cle: Option<PathBuf>,

    /// Étiquette d'instance de l'agent à contacter, si ce n'est pas celui de
    /// cette session : le pipe visé devient
    /// `\\.\pipe\sidvault-<SID>-<étiquette>`. Même convention que
    /// `sidvault-agent --instance-tag`, dont c'est l'usage prévu : faire
    /// coexister un agent isolé sans toucher à celui de l'utilisateur.
    #[arg(long = "instance-tag", global = true)]
    instance_tag: Option<String>,

    /// Mot de passe maître fourni par un harnais de vérification.
    ///
    /// **Compilé hors du binaire livré** (`required-features = ["devtest"]`
    /// côté `Cargo.toml` pour `sidvault-devtest`, `#[cfg(feature = "devtest")]`
    /// ici) : sans cette fonctionnalité, ce champ, l'option qui le remplit et
    /// la branche qui le lit n'existent pas dans l'exécutable. Le refus de
    /// `sidvault` de prendre son mot de passe maître ailleurs que dans une
    /// invite masquée d'un vrai terminal (`docs/j2a-spec.md` §6.1) est une
    /// propriété de sécurité et reste entier dans le binaire livré.
    ///
    /// Existe pour la même raison que `sidvault-devtest` : produire une
    /// transcription de fonctionnement réel du mode agent, que le refus
    /// ci-dessus rend sinon impossible à un exécuteur sans console
    /// interactive. `sidvault-devtest`, lui, ne peut pas la produire : il
    /// n'obtient aucune classe de confiance de l'agent, dont le manifeste de
    /// développement ne connaît que quatre noms de binaires
    /// (`docs/j2a-spec.md` §4.2.1).
    #[cfg(feature = "devtest")]
    #[arg(long = "mot-de-passe-de-test", global = true, hide = true)]
    mot_de_passe_de_test: Option<String>,

    /// Phrase mnémonique fournie par un harnais de vérification, pour
    /// `add-wallet` et `verify-wallet-seed` — même raison que
    /// `--mot-de-passe-de-test` : la lecture masquée d'une phrase
    /// (`terminal::read_masked`) exige elle aussi un vrai terminal, ce qui
    /// rend le chemin normal aussi peu scriptable que l'invite du mot de
    /// passe maître. Les deux commandes lisent une phrase de la même forme
    /// (mots séparés par des espaces) ; rien ne justifie un second nom
    /// d'option pour la même substitution de test.
    #[cfg(feature = "devtest")]
    #[arg(long = "graine-de-test", global = true, hide = true)]
    graine_de_test: Option<String>,

    /// Nouveau mot de passe maître fourni par un harnais de vérification, pour
    /// `change-mot-de-passe` — qui en exige deux, l'actuel et le nouveau.
    ///
    /// **Compilé hors du binaire livré**, comme `--mot-de-passe-de-test` et
    /// pour exactement la même raison : sans cette option, « le nouveau mot de
    /// passe ouvre le coffre et l'ancien ne l'ouvre plus » resterait une
    /// affirmation sans transcription, l'invite masquée d'un vrai terminal
    /// n'étant pas scriptable.
    #[cfg(feature = "devtest")]
    #[arg(long = "nouveau-mot-de-passe-de-test", global = true, hide = true)]
    nouveau_mot_de_passe_de_test: Option<String>,

    /// Écrit une capture `PrintWindow` de la fenêtre du kit dans ce fichier.
    ///
    /// **Compilé hors du binaire livré**, comme `--mot-de-passe-de-test` et
    /// pour la même raison : une fenêtre Win32 ne se clique pas depuis un
    /// script, et sans cette option « la fenêtre du kit affiche bien la clé, le
    /// code QR et le coffre » resterait une affirmation sans transcription.
    /// L'image obtenue porte le kit en clair : elle n'a de sens que contre un
    /// coffre temporaire (`sidvault_cli::recovery_kit::devtest`).
    #[cfg(feature = "devtest")]
    #[arg(long = "kit-capture", global = true, hide = true)]
    kit_capture: Option<PathBuf>,

    /// Geste à effectuer sur la fenêtre du kit : `rien`, ou `annuler-dialogue`
    /// (ouvre la vraie boîte de dialogue d'impression et l'annule). Voir
    /// `--kit-capture` pour la raison d'être de ces options.
    #[cfg(feature = "devtest")]
    #[arg(long = "kit-action", global = true, hide = true)]
    kit_action: Option<String>,

    /// Écrit dans ce fichier le rendu de la feuille **à la résolution d'une
    /// page A4 à 300 points par pouce**, par le même appel de dessin que celui
    /// que reçoit le contexte de périphérique de l'imprimante. C'est ce qui
    /// permet de contrôler la sortie imprimée — et d'y décoder le code QR —
    /// sans mettre du papier dans une imprimante. Voir `--kit-capture`.
    #[cfg(feature = "devtest")]
    #[arg(long = "kit-rendu-impression", global = true, hide = true)]
    kit_rendu_impression: Option<PathBuf>,

    #[command(subcommand)]
    commande: Commande,
}

#[derive(Subcommand)]
enum Commande {
    /// Crée un nouveau coffre. Toujours en mode direct (voir l'en-tête).
    Init,
    /// Change le mot de passe maître. Le coffre n'est pas rechiffré : seul son
    /// keyslot mot de passe est réécrit, et ses paramètres Argon2id sont
    /// recalibrés sur cette machine au passage. Toujours en mode direct.
    #[command(name = "change-mot-de-passe")]
    ChangeMotDePasse {
        /// Tout faire dans des fenêtres natives, sans terminal : c'est ainsi
        /// que la fenêtre de bureau (`sidvault-ui`) lance ce changement, puisqu'elle
        /// n'a pas le droit de voir un mot de passe maître.
        #[arg(long = "fenetre")]
        fenetre: bool,
    },
    /// Tire une nouvelle clé de récupération et remplace le kit perdu. Le
    /// nouveau kit est présenté avant toute écriture, et l'ancienne clé cesse
    /// de fonctionner dès que le coffre réécrit est en place. Toujours en mode
    /// direct.
    #[command(name = "renouveler-cle-de-recuperation")]
    RenouvelerCleDeRecuperation {
        /// Tout faire dans des fenêtres natives, sans terminal (voir
        /// `change-mot-de-passe --fenetre`).
        #[arg(long = "fenetre")]
        fenetre: bool,
    },
    /// Remplace le mot de passe maître **perdu**, avec la clé de récupération
    /// du kit papier. Le fichier-clé doit être présent sur cette machine : la
    /// clé de récupération ouvre le coffre, mais le nouveau keyslot mot de
    /// passe a toujours besoin du fichier-clé comme poivre. La clé de
    /// récupération elle-même n'est pas renouvelée. Toujours en mode direct.
    #[command(name = "reinitialiser-mot-de-passe")]
    ReinitialiserMotDePasse,
    /// Liste les sauvegardes horodatées du coffre, de la plus récente à la
    /// plus ancienne — jamais un secret, seulement des noms de fichiers et
    /// leur taille.
    #[command(name = "lister-sauvegardes")]
    ListerSauvegardes {
        /// Sortie JSON, pour un programme (la fenêtre `sidvault-ui`) plutôt
        /// que pour un humain. Mêmes champs, même ordre.
        #[arg(long = "json")]
        json: bool,
    },
    /// Déclare une extension navigateur auprès du relais : son identifiant
    /// est ajouté à la liste d'autorisation du manifeste d'hôte natif.
    ///
    /// Exige un terminal administrateur — le manifeste vit sous
    /// %ProgramFiles%. Ne touche ni au coffre, ni à l'agent, ni au registre.
    #[command(name = "declarer-extension")]
    DeclarerExtension {
        /// Identifiant que VOTRE navigateur a attribué à l'extension, lu dans
        /// chrome://extensions. Accepté nu (32 lettres) ou en origine
        /// complète « chrome-extension://<identifiant>/ ».
        identifiant: String,
        /// Repartir d'une liste d'autorisation vide au lieu d'ajouter à
        /// l'existante. C'est le chemin de révocation d'un identifiant
        /// périmé ou compromis.
        #[arg(long = "remplacer")]
        remplacer: bool,
    },
    /// Liste les fichiers de conflit du coffre : des changements que l'agent
    /// n'a pas pu écrire parce qu'un autre programme avait modifié le coffre
    /// entre-temps. Jamais un secret.
    #[command(name = "lister-conflits")]
    ListerConflits {
        /// Sortie JSON, pour la fenêtre `sidvault-ui`.
        #[arg(long = "json")]
        json: bool,
    },
    /// Fait d'un fichier de conflit le coffre courant, après avoir sauvegardé
    /// le coffre actuel. Ne demande aucun facteur de déverrouillage.
    #[command(name = "appliquer-conflit")]
    AppliquerConflit {
        /// Nom exact du fichier, tel que rendu par « lister-conflits ».
        nom: String,
        /// Ne pas demander confirmation.
        #[arg(long = "oui")]
        oui: bool,
    },
    /// Garde le coffre actuel et range le fichier de conflit dans les
    /// sauvegardes, sans le supprimer.
    #[command(name = "ecarter-conflit")]
    EcarterConflit {
        /// Nom exact du fichier, tel que rendu par « lister-conflits ».
        nom: String,
        /// Ne pas demander confirmation.
        #[arg(long = "oui")]
        oui: bool,
    },
    /// Restaure une sauvegarde comme coffre courant, après avoir sauvegardé
    /// le fichier courant. Ne demande aucun facteur de déverrouillage : elle
    /// remplace un fichier chiffré par un autre, jamais moins inexploitable
    /// sans un secret.
    #[command(name = "restaurer-sauvegarde")]
    RestaurerSauvegarde {
        /// Nom exact d'une sauvegarde, tel que rendu par « lister-sauvegardes ».
        nom: String,
        /// Ne pas demander confirmation.
        #[arg(long = "oui")]
        oui: bool,
    },
    /// Liste les entrées du coffre (titres, utilisateurs, dossiers — jamais un secret).
    List,
    /// Affiche une entrée. Le mot de passe part au presse-papiers par défaut.
    Show {
        /// Préfixe d'identifiant ou sous-chaîne de titre, insensible à la casse.
        selecteur: String,
        /// Imprime le mot de passe en clair au lieu de le copier.
        #[arg(long = "afficher")]
        afficher: bool,
    },
    /// Ajoute une entrée, de façon interactive.
    Add {
        /// Génère le mot de passe au lieu de le saisir.
        #[arg(long = "generer")]
        generer: bool,
        /// Longueur du mot de passe généré (avec --generer).
        #[arg(long = "longueur")]
        longueur: Option<usize>,
    },
    /// Ajoute une entrée de portefeuille crypto (titre, adresse publique,
    /// note), puis propose d'enregistrer sa phrase mnémonique. Toujours en
    /// mode direct : la phrase ne traverse jamais le pipe de l'agent, même
    /// pour cette création (voir `sidvault_core::wallet_seed`).
    #[command(name = "add-wallet")]
    AddWallet {
        /// Ouvre une fenêtre native au lieu des invites du terminal.
        #[arg(long = "fenetre")]
        fenetre: bool,
        /// Enregistre la phrase même si sa somme de contrôle BIP-39 échoue.
        /// Nécessaire pour les portefeuilles qui utilisent la liste de mots
        /// BIP-39 avec un autre schéma de contrôle — Electrum, notamment.
        #[arg(long = "sans-controle")]
        sans_controle: bool,
    },
    /// Affiche la phrase mnémonique d'un portefeuille déjà enregistré.
    /// Toujours en mode direct, pour la même raison que `add-wallet`. Copiée
    /// au presse-papiers par défaut, comme un mot de passe avec `show` —
    /// `--afficher` l'imprime en clair à la place.
    #[command(name = "reveal-wallet-seed")]
    RevealWalletSeed {
        /// Préfixe d'identifiant ou sous-chaîne de titre, insensible à la casse.
        selecteur: String,
        /// Imprime la phrase en clair au lieu de la copier.
        #[arg(long = "afficher")]
        afficher: bool,
        /// Ouvre une fenêtre native au lieu des invites du terminal.
        #[arg(long = "fenetre")]
        fenetre: bool,
        /// Enregistre la phrase même si sa somme de contrôle BIP-39 échoue,
        /// dans le seul cas où cette commande en enregistre une — quand
        /// aucune graine n'existe encore pour l'entrée visée ; sans effet
        /// quand il y en a déjà une, cette commande ne faisant alors que la
        /// révéler. Nécessaire pour les portefeuilles qui utilisent la liste
        /// de mots BIP-39 avec un autre schéma de contrôle — Electrum,
        /// notamment.
        #[arg(long = "sans-controle")]
        sans_controle: bool,
        /// Montre une ancienne phrase au lieu de l'actuelle : 1 pour la plus
        /// récemment remplacée. Les dates des anciennes phrases s'affichent
        /// au terminal après la révélation de la phrase actuelle.
        #[arg(long = "ancienne")]
        ancienne: Option<usize>,
    },
    /// Remplace la phrase mnémonique d'un portefeuille en **gardant
    /// l'ancienne** dans son historique (au plus 10). Toujours en mode
    /// direct, pour la même raison que `add-wallet`.
    #[command(name = "remplacer-graine")]
    RemplacerGraine {
        /// Préfixe d'identifiant ou sous-chaîne de titre, insensible à la casse.
        selecteur: String,
        /// Ouvre une fenêtre native au lieu des invites du terminal.
        #[arg(long = "fenetre")]
        fenetre: bool,
        /// Enregistre la nouvelle phrase même si sa somme de contrôle BIP-39
        /// échoue (Electrum, notamment).
        #[arg(long = "sans-controle")]
        sans_controle: bool,
    },
    /// Vérifie qu'une phrase correspond à celle enregistrée pour un
    /// portefeuille, **sans jamais l'afficher**.
    ///
    /// Toujours en mode direct, pour la même raison que `add-wallet`. Le
    /// verdict s'affiche ; il n'entre jamais dans le code de sortie, sinon
    /// cette commande deviendrait un oracle qu'un script local pourrait
    /// interroger en boucle pour tester des phrases. Conséquence assumée :
    /// elle n'est pas scriptable.
    #[command(name = "verify-wallet-seed")]
    VerifyWalletSeed {
        /// Préfixe d'identifiant ou sous-chaîne de titre, insensible à la casse.
        selecteur: String,
        /// Ouvre une fenêtre native au lieu des invites du terminal.
        #[arg(long = "fenetre")]
        fenetre: bool,
    },
    /// Modifie une entrée existante.
    Edit {
        /// Préfixe d'identifiant ou sous-chaîne de titre, insensible à la casse.
        selecteur: String,
    },
    /// Supprime une entrée.
    Remove {
        /// Préfixe d'identifiant ou sous-chaîne de titre, insensible à la casse.
        selecteur: String,
        /// Ne pas demander confirmation.
        #[arg(long = "oui")]
        oui: bool,
    },
    /// Génère un mot de passe ou une phrase de passe.
    Generate {
        /// Nombre de mots (phrase de passe). Incompatible avec --longueur.
        #[arg(long = "mots", conflicts_with = "longueur")]
        mots: Option<usize>,
        /// Nombre de caractères (mot de passe). Incompatible avec --mots.
        #[arg(long = "longueur", conflicts_with = "mots")]
        longueur: Option<usize>,
        /// Copie dans le presse-papiers au lieu d'imprimer.
        #[arg(long = "copier")]
        copier: bool,
    },
    /// Affiche le code TOTP courant d'une entrée et ses secondes restantes.
    Totp {
        /// Préfixe d'identifiant ou sous-chaîne de titre, insensible à la casse.
        selecteur: String,
    },
    /// Imprime un feuillet de secours portant toutes les entrées TOTP du
    /// coffre — un code QR `otpauth://` par entrée, à scanner dans une
    /// application d'authentification tierce (Google Authenticator, Aegis,
    /// Bitwarden…). Contrairement au kit de récupération, réexécutable à
    /// tout moment : le coffre garde le générateur TOTP indéfiniment, il n'y
    /// a rien d'irremplaçable à imprimer une seule fois
    /// (`docs/totp-export-spec.md` §1). Toujours en mode direct, pour la
    /// même raison que `reveal-wallet-seed` : c'est cette fenêtre native qui
    /// affiche les secrets, jamais l'agent.
    #[command(name = "export-totp")]
    ExportTotp,
    /// Importe des entrées depuis l'export d'un autre gestionnaire.
    ///
    /// Par défaut, n'est qu'un aperçu : rien n'est écrit tant que
    /// --appliquer n'est pas passé. Toujours en mode direct (voir l'en-tête).
    Import {
        /// Format du fichier d'export.
        #[arg(long = "format", value_enum)]
        format: FormatImportArg,
        /// Chemin du fichier d'export à lire.
        fichier: PathBuf,
        /// Écrit réellement les entrées dans le coffre (sinon : aperçu seul).
        #[arg(long = "appliquer")]
        appliquer: bool,
        /// Met à jour les entrées en doublon au lieu de les ignorer.
        #[arg(long = "remplacer")]
        remplacer: bool,
        /// Mapping de colonnes pour --format generique, par exemple :
        /// titre=Title,mot-de-passe=Password,utilisateur=User,url=Url,note=Notes,totp=OTP,dossier=Folder
        #[arg(long = "colonnes")]
        colonnes: Option<String>,
    },
    /// Commande interne : efface le presse-papiers après un délai, si son
    /// contenu n'a pas changé entre-temps. Le texte attendu est lu sur
    /// l'entrée standard, **jamais passé en argument** (la ligne de commande
    /// d'un processus est lisible par toute la session Windows). Jamais
    /// invoquée directement par l'utilisateur — voir
    /// `sidvault_cli::clipboard`.
    #[command(name = "__clipboard-clear", hide = true)]
    ClipboardClear { delay_secs: u64 },
}

/// Tout ce dont une commande a besoin avant de choisir son transport.
struct Contexte {
    paths: VaultPaths,
    instance_tag: String,
    /// Voir `Cli::mot_de_passe_de_test` : absent du binaire livré.
    #[cfg(feature = "devtest")]
    mot_de_passe_de_test: Option<String>,
    /// Voir `Cli::nouveau_mot_de_passe_de_test` : absent du binaire livré.
    #[cfg(feature = "devtest")]
    nouveau_mot_de_passe_de_test: Option<String>,
    /// Voir `Cli::graine_de_test` : absent du binaire livré.
    #[cfg(feature = "devtest")]
    graine_de_test: Option<String>,
    /// Voir `Cli::kit_capture` : absent du binaire livré.
    #[cfg(feature = "devtest")]
    kit_capture: Option<PathBuf>,
    /// Voir `Cli::kit_action` : absent du binaire livré.
    #[cfg(feature = "devtest")]
    kit_action: Option<String>,
    /// Voir `Cli::kit_rendu_impression` : absent du binaire livré.
    #[cfg(feature = "devtest")]
    kit_rendu_impression: Option<PathBuf>,
    /// Levé par le point d'accroche de vérification quand ses gestes sont
    /// faits. Absent du binaire livré.
    #[cfg(feature = "devtest")]
    kit_pilote_termine: Arc<std::sync::atomic::AtomicBool>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Erreur : {e}");
            ExitCode::from(e.exit_code())
        }
    }
}

fn run(cli: Cli) -> Result<(), CliError> {
    #[cfg(feature = "devtest")]
    let mot_de_passe_de_test = cli.mot_de_passe_de_test.clone();
    #[cfg(feature = "devtest")]
    let nouveau_mot_de_passe_de_test = cli.nouveau_mot_de_passe_de_test.clone();
    #[cfg(feature = "devtest")]
    let graine_de_test = cli.graine_de_test.clone();
    #[cfg(feature = "devtest")]
    let kit_capture = cli.kit_capture.clone();
    #[cfg(feature = "devtest")]
    let kit_action = cli.kit_action.clone();
    #[cfg(feature = "devtest")]
    let kit_rendu_impression = cli.kit_rendu_impression.clone();

    let Cli {
        coffre,
        fichier_cle,
        instance_tag,
        commande,
        ..
    } = cli;

    // Traitée avant toute résolution de chemin de coffre : cette commande
    // interne n'a besoin ni du coffre, ni du fichier-clé, ni d'un agent.
    if let Commande::ClipboardClear { delay_secs } = commande {
        // L'entrée standard est lue **avant** l'attente : le parent y écrit
        // le texte attendu puis ferme le tube juste après nous avoir lancés,
        // et n'a aucune raison de rester bloqué le temps du délai.
        //
        // Aucun message n'est produit sur les chemins d'échec : ce processus
        // n'a pas d'interlocuteur (sorties fermées par le parent), et le
        // seul contenu dont il dispose est un secret.
        let Ok(attendu) = clipboard::read_expected_text_from_stdin() else {
            return Ok(());
        };
        if attendu.is_empty() {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_secs(delay_secs));
        let _ = clipboard::clear_if_content_unchanged(&attendu);
        return Ok(());
    }

    // Traitée ici, comme « clipboard-clear » juste au-dessus : cette commande
    // ne touche ni au coffre, ni au fichier-clé, ni à l'agent. Résoudre un
    // chemin de coffre avant elle ferait échouer une déclaration parfaitement
    // valide sur une machine où aucun coffre n'existe encore — or déclarer
    // l'extension avant de créer son coffre est un ordre légitime.
    if let Commande::DeclarerExtension {
        identifiant,
        remplacer,
    } = &commande
    {
        return run_declarer_extension(identifiant, *remplacer);
    }

    let paths = VaultPaths::resolve(coffre, fichier_cle)?;
    atomic_write::sweep_orphan_temps(paths.vault());

    let contexte = Contexte {
        paths,
        instance_tag: instance_tag.unwrap_or_default(),
        #[cfg(feature = "devtest")]
        mot_de_passe_de_test,
        #[cfg(feature = "devtest")]
        nouveau_mot_de_passe_de_test,
        #[cfg(feature = "devtest")]
        graine_de_test,
        #[cfg(feature = "devtest")]
        kit_capture,
        #[cfg(feature = "devtest")]
        kit_action,
        #[cfg(feature = "devtest")]
        kit_rendu_impression,
        #[cfg(feature = "devtest")]
        kit_pilote_termine: Arc::new(std::sync::atomic::AtomicBool::new(false)),
    };

    match commande {
        Commande::Init => run_init(&contexte),
        Commande::ChangeMotDePasse { fenetre: false } => run_change_mot_de_passe(&contexte),
        Commande::ChangeMotDePasse { fenetre: true } => run_change_mot_de_passe_fenetre(&contexte),
        Commande::RenouvelerCleDeRecuperation { fenetre: false } => {
            run_renouveler_cle_de_recuperation(&contexte)
        }
        Commande::RenouvelerCleDeRecuperation { fenetre: true } => {
            run_renouveler_cle_de_recuperation_fenetre(&contexte)
        }
        Commande::ReinitialiserMotDePasse => run_reinitialiser_mot_de_passe(&contexte),
        Commande::ListerSauvegardes { json } => run_lister_sauvegardes(&contexte, json),
        Commande::ListerConflits { json } => run_lister_conflits(&contexte, json),
        Commande::AppliquerConflit { nom, oui } => run_appliquer_conflit(&contexte, &nom, oui),
        Commande::EcarterConflit { nom, oui } => run_ecarter_conflit(&contexte, &nom, oui),
        Commande::RestaurerSauvegarde { nom, oui } => {
            run_restaurer_sauvegarde(&contexte, &nom, oui)
        }
        Commande::List => run_list(&contexte),
        Commande::Show {
            selecteur,
            afficher,
        } => run_show(&contexte, &selecteur, afficher),
        Commande::Add { generer, longueur } => run_add(&contexte, generer, longueur),
        Commande::AddWallet {
            fenetre,
            sans_controle,
        } => run_add_wallet(&contexte, fenetre, sans_controle),
        Commande::RevealWalletSeed {
            selecteur,
            afficher,
            fenetre,
            sans_controle,
            ancienne,
        } => run_reveal_wallet_seed(
            &contexte,
            &selecteur,
            afficher,
            fenetre,
            sans_controle,
            ancienne,
        ),
        Commande::RemplacerGraine {
            selecteur,
            fenetre,
            sans_controle,
        } => run_remplacer_graine(&contexte, &selecteur, fenetre, sans_controle),
        Commande::VerifyWalletSeed { selecteur, fenetre } => {
            run_verify_wallet_seed(&contexte, &selecteur, fenetre)
        }
        Commande::Edit { selecteur } => run_edit(&contexte, &selecteur),
        Commande::Remove { selecteur, oui } => run_remove(&contexte, &selecteur, oui),
        Commande::Generate {
            mots,
            longueur,
            copier,
        } => run_generate(&contexte, mots, longueur, copier),
        Commande::Totp { selecteur } => run_totp(&contexte, &selecteur),
        Commande::ExportTotp => run_export_totp(&contexte),
        Commande::Import {
            format,
            fichier,
            appliquer,
            remplacer,
            colonnes,
        } => run_import(
            &contexte.paths,
            format.into(),
            &fichier,
            appliquer,
            remplacer,
            colonnes,
        ),
        Commande::ClipboardClear { .. } => unreachable!("traité plus haut"),
        Commande::DeclarerExtension { .. } => unreachable!("traité plus haut"),
    }
}

// ---------------------------------------------------------------------------
// Choix du transport
// ---------------------------------------------------------------------------

/// Choisit le transport et **annonce** lequel a été retenu.
///
/// L'annonce part sur la sortie d'erreur, jamais sur la sortie standard : elle
/// décrit comment la commande a été servie, pas ce qu'elle a produit, et
/// `sidvault list | ...` ne doit pas se retrouver avec une ligne de plus dans
/// ses données. Elle est émise **avant** toute invite, pour que l'utilisateur
/// qui voit une demande de mot de passe sache déjà pourquoi elle arrive.
fn ouvrir_le_transport(contexte: &Contexte) -> Option<AgentSession> {
    let choix = agent::choisir(&contexte.paths, &contexte.instance_tag);
    eprintln!("{}", choix.annonce);
    choix.session
}

/// Lit le mot de passe maître dans une invite masquée d'un vrai terminal.
///
/// Seule provenance autorisée dans le binaire livré : ni argument, ni variable
/// d'environnement, ni fichier, ni tube (`docs/j2a-spec.md` §6.1). La branche
/// de vérification ci-dessous n'existe pas sans la fonctionnalité `devtest` —
/// voir `Cli::mot_de_passe_de_test`.
fn lire_mot_de_passe_maitre(contexte: &Contexte) -> Result<Zeroizing<String>, CliError> {
    lire_mot_de_passe_maitre_avec_invite(contexte, "Mot de passe maître : ")
}

/// Même règle, avec une invite choisie par l'appelant : les commandes de
/// rotation demandent le mot de passe maître **actuel**, ce qu'il vaut mieux
/// dire quand un nouveau va être demandé juste après.
fn lire_mot_de_passe_maitre_avec_invite(
    contexte: &Contexte,
    invite: &str,
) -> Result<Zeroizing<String>, CliError> {
    #[cfg(feature = "devtest")]
    if let Some(valeur) = &contexte.mot_de_passe_de_test {
        return Ok(Zeroizing::new(valeur.clone()));
    }
    let _ = contexte;
    master_password::read_once(invite)
}

/// S'assure que l'agent détient un coffre ouvert, et dit ce qu'il en a coûté.
///
/// C'est ici que le bénéfice du mode agent devient visible : quand le coffre
/// est déjà déverrouillé, la commande se déroule sans qu'aucun secret ne soit
/// demandé, et l'utilisateur l'apprend explicitement plutôt que de devoir
/// déduire d'une absence d'invite que tout va bien.
fn deverrouiller_par_l_agent(
    session: &mut AgentSession,
    contexte: &Contexte,
) -> Result<(), CliError> {
    if session.ensure_unlocked(&contexte.paths, || lire_mot_de_passe_maitre(contexte))? {
        eprintln!(
            "Coffre déverrouillé dans l'agent : les commandes suivantes ne redemanderont pas ce \
             mot de passe tant qu'il le restera."
        );
    } else {
        eprintln!("Coffre déjà déverrouillé par l'agent : aucun mot de passe demandé.");
    }
    Ok(())
}

/// Ouvre le coffre en mode direct, ce qui exige le mot de passe maître.
fn ouvrir_en_direct(contexte: &Contexte) -> Result<sidvault_core::UnlockedVault, CliError> {
    let mdp = lire_mot_de_passe_maitre(contexte)?;
    vault_ops::open(&contexte.paths, mdp.as_bytes())
}

// ---------------------------------------------------------------------------
// Affichage — le même pour les deux transports
// ---------------------------------------------------------------------------

fn afficher_liste(resume: &[EntrySummary]) {
    if resume.is_empty() {
        println!("Ce coffre ne contient encore aucune entrée.");
        return;
    }
    for e in resume {
        let utilisateur = e.username.as_deref().unwrap_or("-");
        let dossier = e.folder.as_deref().unwrap_or("-");
        println!(
            "{}  {:<30}  {:<24}  {}",
            &e.id[..8],
            e.title,
            utilisateur,
            dossier
        );
    }
}

fn afficher_entree(entree: &ShownEntry, afficher: bool) {
    println!("Titre       : {}", entree.title);
    if let Some(u) = &entree.username {
        println!("Utilisateur : {u}");
    }
    if !entree.urls.is_empty() {
        println!("URL         : {}", entree.urls.join(", "));
    }
    if let Some(n) = &entree.note {
        println!("Note        : {n}");
    }
    if let Some(totp) = &entree.totp {
        println!(
            "Code TOTP   : {} (expire dans {}s)",
            totp.code, totp.seconds_remaining
        );
    }

    match (&entree.password, afficher) {
        (Some(mdp_entree), true) => {
            eprintln!("Avertissement : le mot de passe est affiché en clair ci-dessous.");
            println!("Mot de passe : {mdp_entree}");
        }
        (Some(mdp_entree), false) => match clipboard::copy_excluded(mdp_entree) {
            // L'effacement est programmé **avant** d'être annoncé : annoncer
            // d'abord ferait lire à l'utilisateur une promesse, puis son
            // démenti. Le démenti part sur la sortie standard comme la
            // promesse qu'il corrige, et non sur la sortie d'erreur, pour
            // qu'il ne disparaisse pas quand la sortie est redirigée.
            Ok(_) => match clipboard::schedule_clear(mdp_entree) {
                Ok(()) => println!(
                    "Mot de passe copié dans le presse-papiers (effacement automatique dans {}s).",
                    clipboard::CLEAR_AFTER_SECS
                ),
                Err(e) => println!(
                    "Mot de passe copié dans le presse-papiers, mais son effacement \
                     automatique n'a pas pu être programmé ({e}) : videz le presse-papiers \
                     vous-même après usage."
                ),
            },
            Err(e) => {
                eprintln!("Avertissement : {e}. Utilisez --afficher pour le voir directement.")
            }
        },
        (None, _) => {}
    }
}

/// Sortie d'une valeur générée : presse-papiers par défaut de `--copier`,
/// impression sinon. Le presse-papiers reste écrit par ce processus dans les
/// deux modes — `docs/j2a-spec.md` §6.3 prévoit que ce soit l'agent qui le
/// fasse, mais le message `CopyToClipboard` est différé
/// (`crates/sidvault-agent/src/lib.rs`) et le chemin existant est conservé
/// tel quel plutôt que dupliqué.
fn sortir_valeur_generee(valeur: &str, copier: bool) {
    if !copier {
        println!("{valeur}");
        return;
    }
    match clipboard::copy_excluded(valeur) {
        // Même ordre que pour `show` : programmer, puis annoncer ce qui est
        // effectivement vrai.
        Ok(_) => match clipboard::schedule_clear(valeur) {
            Ok(()) => println!(
                "Copié dans le presse-papiers (effacement automatique dans {}s).",
                clipboard::CLEAR_AFTER_SECS
            ),
            Err(e) => println!(
                "Copié dans le presse-papiers, mais l'effacement automatique n'a pas \
                 pu être programmé ({e}) : videz le presse-papiers vous-même après usage."
            ),
        },
        Err(e) => {
            eprintln!("Avertissement : {e}. Impression à la place.");
            println!("{valeur}");
        }
    }
}

// ---------------------------------------------------------------------------
// Saisie interactive — la même pour les deux transports
// ---------------------------------------------------------------------------

fn read_masked_with_confirmation(prompt1: &str, prompt2: &str) -> Result<String, CliError> {
    loop {
        let a = terminal::read_masked(prompt1)?;
        let b = terminal::read_masked(prompt2)?;
        if master_password::passwords_match(&a, &b) {
            return Ok((*a).clone());
        }
        eprintln!("Les deux saisies ne correspondent pas, réessayez.");
    }
}

/// Invites de `add`. `generer_mot_de_passe` est fourni par l'appelant : c'est
/// l'agent qui génère en mode agent (une seule implémentation de l'entropie
/// dans tout le système, `docs/j2a-spec.md` §6.2) et `sidvault-core` en mode
/// direct.
fn saisir_ajout(
    generer: bool,
    longueur: Option<usize>,
    mut generer_mot_de_passe: impl FnMut(usize) -> Result<Zeroizing<String>, CliError>,
) -> Result<EntryFields, CliError> {
    let title = terminal::read_line("Titre : ")?;
    let username = terminal::read_line("Nom d'utilisateur (facultatif) : ")?;
    let url = terminal::read_line("URL (facultative) : ")?;

    let password = if generer {
        let longueur = longueur.unwrap_or(commands::generate::DEFAULT_PASSWORD_LENGTH);
        let genere = generer_mot_de_passe(longueur)?;
        println!("Mot de passe généré : {}", *genere);
        (*genere).clone()
    } else {
        read_masked_with_confirmation("Mot de passe : ", "Confirmez le mot de passe : ")?
    };

    let note = terminal::read_line("Note (facultative) : ")?;
    let totp_secret = terminal::read_line("Secret TOTP, Base32 ou URI otpauth:// (facultatif) : ")?;

    Ok(EntryFields {
        title,
        username,
        url,
        password,
        note,
        totp_secret,
    })
}

/// Contenu actuel d'une entrée, tel que les invites de `edit` le proposent par
/// défaut. Les deux transports le remplissent, chacun à sa façon.
struct ValeursActuelles {
    title: String,
    username: String,
    url: String,
    password: String,
    note: String,
    totp_present: bool,
}

fn read_or_keep(label: &str, current: &str) -> Result<String, CliError> {
    let affiche = if current.is_empty() { "vide" } else { current };
    let saisie = terminal::read_line(&format!("{label} [{affiche}] : "))?;
    Ok(if saisie.is_empty() {
        current.to_owned()
    } else {
        saisie
    })
}

/// Invites de `edit`. Renvoie les champs saisis et si la saisie TOTP a été
/// laissée vide — auquel cas la politique de l'invite est de **conserver**
/// l'existant, là où `commands::edit::edit` interpréterait une saisie vide
/// comme un effacement du générateur.
fn saisir_edition(actuel: &ValeursActuelles) -> Result<(EntryFields, bool), CliError> {
    println!(
        "Modification de « {} ». Laissez vide pour conserver la valeur actuelle.",
        actuel.title
    );
    let title = read_or_keep("Titre", &actuel.title)?;
    let username = read_or_keep("Nom d'utilisateur", &actuel.username)?;
    let url = read_or_keep("URL", &actuel.url)?;

    let changer_mdp = terminal::read_yes_no("Changer le mot de passe ?", false)?;
    let password = if changer_mdp {
        read_masked_with_confirmation(
            "Nouveau mot de passe : ",
            "Confirmez le nouveau mot de passe : ",
        )?
    } else {
        actuel.password.clone()
    };

    let note = read_or_keep("Note", &actuel.note)?;

    let invite_totp = if actuel.totp_present {
        "Secret TOTP, Base32 ou URI otpauth:// [existant, laissez vide pour le conserver] : "
    } else {
        "Secret TOTP, Base32 ou URI otpauth:// (facultatif) : "
    };
    let totp_secret = terminal::read_line(invite_totp)?;
    let totp_laisse_vide = totp_secret.trim().is_empty();

    Ok((
        EntryFields {
            title,
            username,
            url,
            password,
            note,
            totp_secret,
        },
        totp_laisse_vide,
    ))
}

// ---------------------------------------------------------------------------
// Commandes
// ---------------------------------------------------------------------------

/// `sidvault init` — **toujours en mode direct**, sans même chercher un agent.
///
/// `CreateVault` et `ConfirmVaultCreation` sont délibérément différés par
/// l'agent (`crates/sidvault-agent/src/lib.rs`) : il n'existe donc aucun
/// message qui puisse lui faire créer un coffre, et la création reste le rôle
/// de ce binaire. C'est aussi ce qui explique que l'agent doive être redémarré
/// après un `init` : il ne lit le fichier coffre qu'à son démarrage.
///
/// # Le kit de récupération vient avant la confirmation
///
/// La séquence est : préparer le coffre en mémoire, **faire apparaître le kit**
/// dans une fenêtre native, demander la confirmation tapée, et n'écrire
/// qu'ensuite. La confirmation atteste donc « je détiens ce kit », pas « j'ai
/// vu défiler du texte » : la fenêtre reste ouverte pendant qu'elle est tapée,
/// et rien n'est écrit sur disque avant qu'elle ne soit correcte
/// (`docs/design.md` §4.8, §7.2 état « Création en attente »).
fn run_init(contexte: &Contexte) -> Result<(), CliError> {
    let paths = &contexte.paths;
    if paths.vault().exists() {
        return Err(CliError::VaultAlreadyExists(paths.vault().to_path_buf()));
    }

    println!(
        "Création d'un nouveau coffre SidVault à {}.",
        paths.vault().display()
    );
    println!("Calibration des paramètres Argon2id sur cette machine (environ 1,5 s)...");
    let argon2 = argon2_calib::calibrate_for_this_machine();
    println!(
        "Paramètres retenus : {} Mio de mémoire, {} passe(s), parallélisme {}.",
        argon2.m_kib / 1024,
        argon2.t,
        argon2.p
    );
    println!();

    let mdp = lire_mot_de_passe_maitre_de_creation(contexte)?;

    let mut rng = OsRng;
    let maintenant = time_fmt::now_unix_ms();
    let prepared = commands::init::prepare(mdp.as_bytes(), argon2, maintenant, &mut rng)?;
    drop(mdp);

    let kit = recovery_kit::Kit::etablir(
        &prepared.recovery_key,
        &prepared.keyfile_bytes,
        prepared.vault.vault_id().as_bytes(),
        maintenant,
    )?;
    rendre_le_kit_pour_impression(contexte, &kit);
    let mut poignee = recovery_kit::afficher(kit, pilote_du_kit(contexte));

    println!();
    println!("=== KIT DE RÉCUPÉRATION ===");
    println!();
    if poignee.attendre_l_apparition(std::time::Duration::from_secs(10)) {
        println!(
            "Une fenêtre SidVault affiche votre kit de récupération : la clé, le code QR du \
             fichier-clé, et le coffre auquel ils appartiennent."
        );
        println!(
            "Imprimez-la depuis cette fenêtre, ou recopiez la clé à la main sur du papier. Elle \
             reste affichée pendant que vous confirmez ci-dessous."
        );
        println!(
            "Cette clé ne sera plus jamais réaffichée : le coffre n'en garde que de quoi la \
             vérifier, jamais la clé elle-même."
        );
    } else {
        // Repli : sans fenêtre, la clé doit rester lisible quelque part, même
        // au prix de l'historique du terminal — la perdre serait bien pire.
        println!(
            "La fenêtre du kit n'a pas pu s'ouvrir sur cette machine. La clé est donc affichée \
             ici, faute de mieux :"
        );
        println!();
        println!("{}", *encode_recovery_key(&prepared.recovery_key));
        println!();
        println!(
            "ATTENTION : l'historique de ce terminal contient maintenant cette clé en clair. \
             Recopiez-la sur du papier, puis fermez cette fenêtre de terminal."
        );
        println!(
            "Cette clé ne sera plus jamais réaffichée : le coffre n'en garde que de quoi la \
             vérifier, jamais la clé elle-même."
        );
    }
    println!();

    attendre_le_pilote_du_kit(contexte);

    let confirmation = terminal::read_line(&format!(
        "Tapez « {} » pour attester que vous détenez ce kit — imprimé ou recopié — et créer le \
         coffre : ",
        commands::init::CONFIRMATION_TOKEN
    ))?;
    if !commands::init::confirmation_matches(&confirmation) {
        // La fenêtre se referme avec la poignée : rien n'a été écrit, et le
        // coffre préparé disparaît avec le processus.
        return Err(CliError::CreationNotConfirmed);
    }

    poignee.demander_fermeture();
    // Borné : une boîte de dialogue d'impression encore ouverte tient le fil de
    // la fenêtre dans sa boucle modale, et attendre sans fin donnerait un
    // programme figé sans un mot.
    let issue = poignee.attendre_au_plus(std::time::Duration::from_secs(60));

    commands::init::commit(paths, prepared, &mut rng)?;
    println!();
    println!("Coffre créé : {}", paths.vault().display());
    println!("Fichier-clé écrit : {}", paths.keyfile().display());
    annoncer_le_sort_du_kit(&issue, "Le coffre est créé");
    println!(
        "Conservez le fichier-clé séparément du coffre : lui seul, avec le mot de passe \
         maître, ouvre ce coffre sur cette machine."
    );
    println!(
        "Si un agent SidVault tourne déjà, redémarrez-le : il ne lit le fichier coffre qu'à son \
         démarrage."
    );
    Ok(())
}

/// Dit ce qu'il est advenu du kit, sans jamais laisser croire qu'il a été
/// imprimé quand il ne l'a pas été.
///
/// `None` : la fenêtre n'était pas refermée au bout du délai, donc l'issue de
/// l'impression n'est pas connue. Ce cas se dit, il ne se devine pas — et il ne
/// se range surtout pas du côté « imprimé ».
///
/// `constat` nomme ce qui vient d'être écrit sur disque — « Le coffre est
/// créé », « La clé de récupération est remplacée » — parce que la phrase
/// d'échec d'impression doit dire lequel des deux : ce message est apparu tel
/// quel après un renouvellement en affirmant que le coffre venait d'être créé,
/// ce qui est faux et de nature à faire douter de ce qui a réellement eu lieu
/// au moment précis où l'utilisateur apprend que son kit n'est pas sorti de
/// l'imprimante.
fn annoncer_le_sort_du_kit(issue: &Option<recovery_kit::KitOutcome>, constat: &str) {
    let Some(issue) = issue else {
        println!(
            "Kit de récupération : la fenêtre du kit est encore ouverte — probablement derrière \
             une boîte de dialogue d'impression. L'état de l'impression n'est donc pas connu : \
             vérifiez la feuille sortie de l'imprimante, et fermez la fenêtre quand vous aurez \
             fini."
        );
        return;
    };
    if issue.imprime() {
        println!(
            "Kit de récupération : envoyé à l'imprimante. Vérifiez que la feuille est lisible, \
             puis rangez-la hors ligne."
        );
        return;
    }
    println!(
        "Kit de récupération : AUCUNE IMPRESSION N'A ABOUTI. {constat}, mais votre seul exemplaire \
         de la clé de récupération est celui que vous venez de recopier à la main."
    );
    if let Some(raison) = issue.dernier_echec() {
        println!("  Dernière tentative d'impression : {raison}");
    }
    println!(
        "  Si vous ne l'avez pas recopiée, ce coffre n'a pas de kit de récupération : personne, \
         éditeur compris, ne pourra le rouvrir sans le mot de passe maître et le fichier-clé."
    );
}

/// Lit le mot de passe maître de création, deux fois, dans une invite masquée.
///
/// Même règle et même exception de vérification que
/// [`lire_mot_de_passe_maitre`] : la branche `devtest` n'existe pas dans le
/// binaire livré, où seule une invite masquée d'un vrai terminal est acceptée.
fn lire_mot_de_passe_maitre_de_creation(
    contexte: &Contexte,
) -> Result<Zeroizing<String>, CliError> {
    #[cfg(feature = "devtest")]
    if let Some(valeur) = &contexte.mot_de_passe_de_test {
        return Ok(Zeroizing::new(valeur.clone()));
    }
    let _ = contexte;
    master_password::read_with_confirmation(
        "Nouveau mot de passe maître : ",
        "Confirmez le mot de passe maître : ",
    )
}

// ---------------------------------------------------------------------------
// Rotation d'un facteur de déverrouillage — toujours en mode direct
// ---------------------------------------------------------------------------

/// `sidvault change-mot-de-passe` — réemballe le keyslot mot de passe maître.
///
/// **Toujours en mode direct**, sans même chercher un agent : la justification
/// est en tête de ce fichier et, en détail, en tête de
/// `sidvault_cli::commands::rotation`. En un mot : cette opération exige de
/// détenir le mot de passe maître, ce que ce binaire sait déjà faire, et la
/// router par l'agent n'ajouterait qu'une surface de protocole.
///
/// Séquence : prouver l'accès courant, recalibrer, saisir le nouveau mot de
/// passe deux fois, réemballer, vérifier que le fichier candidat se rouvre, et
/// n'écrire qu'alors.
fn run_change_mot_de_passe(contexte: &Contexte) -> Result<(), CliError> {
    let paths = &contexte.paths;
    println!(
        "Changement du mot de passe maître du coffre {}.",
        paths.vault().display()
    );
    println!(
        "Le contenu du coffre n'est pas rechiffré : seul son keyslot mot de passe, 128 octets, est \
         réécrit. La clé qui chiffre vos entrées ne change pas."
    );
    println!("Le fichier-clé n'est pas remplacé : votre kit de récupération reste valable.");
    println!();

    // 1. Preuve d'accès : le coffre est réellement ouvert avec le mot de passe
    //    courant avant qu'on ne demande quoi que ce soit d'autre. Un mot de
    //    passe erroné est ainsi refusé sans avoir fait saisir deux fois un
    //    nouveau mot de passe pour rien.
    let actuel = lire_mot_de_passe_maitre_avec_invite(contexte, "Mot de passe maître actuel : ")?;
    let prepare = commands::rotation::preparer_changement(paths, actuel.as_bytes())?;
    drop(actuel);
    println!("Mot de passe actuel accepté : le coffre est ouvert.");

    // 2. Recalibration. **Délibérée** : un coffre créé sur une machine plus
    //    modeste — ou avant un changement de matériel — porte un coût de
    //    dérivation qui n'est plus celui que cette machine sait payer. Un
    //    changement de mot de passe est l'occasion naturelle de le rafraîchir,
    //    puisque le keyslot est de toute façon réécrit ; en faire une opération
    //    séparée serait une opération que personne ne penserait à lancer.
    println!();
    println!("Calibration des paramètres Argon2id sur cette machine (environ 1,5 s)...");
    let argon2 = argon2_calib::calibrate_for_this_machine();
    match prepare.argon2_actuel() {
        Some(avant) if avant == argon2 => println!(
            "Paramètres inchangés : {} Mio de mémoire, {} passe(s), parallélisme {}.",
            argon2.m_kib / 1024,
            argon2.t,
            argon2.p
        ),
        Some(avant) => println!(
            "Paramètres réinscrits : {} Mio / {} passe(s) / parallélisme {} — ils étaient de {} \
             Mio / {} passe(s) / parallélisme {}.",
            argon2.m_kib / 1024,
            argon2.t,
            argon2.p,
            avant.m_kib / 1024,
            avant.t,
            avant.p
        ),
        None => println!(
            "Paramètres retenus : {} Mio de mémoire, {} passe(s), parallélisme {}.",
            argon2.m_kib / 1024,
            argon2.t,
            argon2.p
        ),
    }
    println!();

    // 3. Le nouveau mot de passe, saisi deux fois : une faute de frappe non
    //    détectée enfermerait le coffre derrière un mot de passe que personne
    //    ne connaît.
    let nouveau = lire_nouveau_mot_de_passe_maitre(contexte)?;

    println!();
    println!(
        "Réécriture du keyslot, puis vérification qu'il rouvre bien le coffre avant de remplacer \
         le fichier (quelques secondes)..."
    );
    let mut rng = OsRng;
    let issue = commands::rotation::appliquer_changement(
        paths,
        prepare,
        nouveau.as_bytes(),
        argon2,
        &mut rng,
    )?;
    drop(nouveau);

    println!();
    println!("Mot de passe maître changé. L'ancien n'ouvre plus ce coffre.");
    println!(
        "Coffre : {} (identifiant {})",
        paths.vault().display(),
        recovery_kit::sheet::identifiant_abrege(issue.vault_id.as_bytes())
    );
    annoncer_la_sauvegarde(&issue.rapport, paths);
    annoncer_les_sauvegardes_apres_rotation(paths, "l'ancien mot de passe maître");
    println!();
    println!(
        "Votre fichier-clé et votre clé de récupération sont inchangés : ils ouvrent toujours ce \
         coffre."
    );
    println!(
        "Si un agent SidVault tourne, il détient encore la clé obtenue avec l'ancien mot de \
         passe : redémarrez-le pour qu'il relise le fichier."
    );
    Ok(())
}

/// `sidvault change-mot-de-passe --fenetre` : le même changement, entièrement
/// dans des fenêtres natives.
///
/// L'écran d'ouverture fait la preuve d'accès (mot de passe courant et
/// fichier-clé) ; l'écran suivant demande le nouveau mot de passe deux fois ;
/// la réécriture est celle du terminal, recalibration comprise
/// (`commands::rotation`). L'issue se dit dans une boîte de message native,
/// en phrases constantes : rien de saisi n'y est recopié. Une fermeture de
/// fenêtre rend [`CliError::FenetrePortefeuilleAnnulee`], sans rien écrire.
fn run_change_mot_de_passe_fenetre(contexte: &Contexte) -> Result<(), CliError> {
    use sidvault_cli::wallet_window::{nouveau_mot_de_passe, ouverture};

    let paths = &contexte.paths;
    let Some((coffre, cle)) = ouverture::afficher_avec_cle(paths)? else {
        return Err(CliError::FenetrePortefeuilleAnnulee);
    };
    let prepare = commands::rotation::ChangementPrepare::depuis_coffre_ouvert(coffre, cle);
    let Some(nouveau) = nouveau_mot_de_passe::afficher()? else {
        return Err(CliError::FenetrePortefeuilleAnnulee);
    };

    let argon2 = argon2_calib::calibrate_for_this_machine();
    let mut rng = OsRng;
    let issue = commands::rotation::appliquer_changement(
        paths,
        prepare,
        nouveau.as_bytes(),
        argon2,
        &mut rng,
    );
    drop(nouveau);

    match issue {
        Ok(_) => {
            boite_de_message(
                "SidVault : mot de passe maître changé",
                "Le mot de passe maître est changé : l'ancien n'ouvre plus ce coffre.\n\n\
                 Le fichier-clé et la clé de récupération sont inchangés. L'ancien coffre est \
                 sauvegardé, et ces sauvegardes s'ouvrent encore avec l'ancien mot de passe \
                 jusqu'à leur rotation.",
                false,
            );
            Ok(())
        }
        Err(erreur) => {
            boite_de_message(
                "SidVault : changement impossible",
                "Le mot de passe maître n'a pas été changé : le coffre est resté tel quel.",
                true,
            );
            Err(erreur)
        }
    }
}

/// `sidvault renouveler-cle-de-recuperation --fenetre` : le même
/// renouvellement, entièrement dans des fenêtres natives.
///
/// Écran d'ouverture (preuve d'accès), puis le nouveau kit dans sa fenêtre
/// habituelle, et en même temps la confirmation tapée, la même phrase que
/// le terminal. **Rien n'est écrit sans elle** : une annulation laisse
/// l'ancienne clé en place.
fn run_renouveler_cle_de_recuperation_fenetre(contexte: &Contexte) -> Result<(), CliError> {
    use sidvault_cli::wallet_window::{confirmation, ouverture};

    let paths = &contexte.paths;
    let Some((coffre, cle)) = ouverture::afficher_avec_cle(paths)? else {
        return Err(CliError::FenetrePortefeuilleAnnulee);
    };
    let mut rng = OsRng;
    let prepare =
        commands::rotation::RenouvellementPrepare::depuis_coffre_ouvert(coffre, cle, &mut rng)?;

    let kit = recovery_kit::Kit::etablir(
        prepare.recovery_key(),
        prepare.keyfile_bytes(),
        prepare.vault_id().as_bytes(),
        time_fmt::now_unix_ms(),
    )?;
    let mut poignee = recovery_kit::afficher(kit, pilote_du_kit(contexte));
    if !poignee.attendre_l_apparition(std::time::Duration::from_secs(10)) {
        // Sans fenêtre de kit, la nouvelle clé ne serait montrée nulle part :
        // rien n'est écrit, l'ancienne clé reste la bonne.
        boite_de_message(
            "SidVault : renouvellement impossible",
            "La fenêtre du nouveau kit n'a pas pu s'ouvrir. Rien n'a été modifié : votre clé de \
             récupération actuelle reste valable.",
            true,
        );
        return Err(CliError::RenewalNotConfirmed);
    }

    let confirme = confirmation::afficher()?;
    poignee.demander_fermeture();
    let _ = poignee.attendre_au_plus(std::time::Duration::from_secs(60));
    if !confirme {
        return Err(CliError::RenewalNotConfirmed);
    }

    match commands::rotation::valider_renouvellement(paths, prepare, &mut rng) {
        Ok(_) => {
            boite_de_message(
                "SidVault : clé de récupération remplacée",
                "La nouvelle clé de récupération est en place : l'ancienne n'ouvre plus ce \
                 coffre. Détruisez l'ancienne feuille.\n\nLe mot de passe maître et le \
                 fichier-clé sont inchangés.",
                false,
            );
            Ok(())
        }
        Err(erreur) => {
            boite_de_message(
                "SidVault : renouvellement impossible",
                "La clé de récupération n'a pas été remplacée : votre clé actuelle reste valable.",
                true,
            );
            Err(erreur)
        }
    }
}

/// Boîte de message native, pour dire l'issue d'un flux `--fenetre` sans
/// terminal. Le texte est toujours une constante du programme.
fn boite_de_message(titre: &str, texte: &str, erreur: bool) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        MessageBoxW, MB_ICONERROR, MB_ICONINFORMATION, MB_OK, MB_SETFOREGROUND,
    };
    let large = |s: &str| {
        s.encode_utf16()
            .chain(std::iter::once(0))
            .collect::<Vec<u16>>()
    };
    let (titre, texte) = (large(titre), large(texte));
    let icone = if erreur {
        MB_ICONERROR
    } else {
        MB_ICONINFORMATION
    };
    // SAFETY: deux chaînes larges terminées par zéro, vivantes pendant l'appel ;
    // aucune fenêtre parente.
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            texte.as_ptr(),
            titre.as_ptr(),
            MB_OK | icone | MB_SETFOREGROUND,
        );
    }
}

/// `sidvault reinitialiser-mot-de-passe` — remplace un mot de passe maître
/// perdu, avec la clé de récupération.
///
/// **Toujours en mode direct**, pour les raisons données en tête de ce
/// fichier. Justification complète de la commande dans
/// `sidvault_cli::commands::recovery_reset`.
fn run_reinitialiser_mot_de_passe(contexte: &Contexte) -> Result<(), CliError> {
    let paths = &contexte.paths;
    println!(
        "Réinitialisation du mot de passe maître du coffre {}, avec la clé de récupération.",
        paths.vault().display()
    );
    println!(
        "Le fichier-clé doit être présent sur cette machine : la clé de récupération ouvre le \
         coffre, mais le nouveau mot de passe en a besoin comme second facteur."
    );
    println!("Votre clé de récupération actuelle continue de fonctionner après cette opération.");
    println!();

    // 1. Preuve d'accès : le coffre est réellement ouvert avec la clé de
    //    récupération avant qu'on ne demande quoi que ce soit d'autre.
    let cle = lire_cle_de_recuperation(contexte)?;
    let prepare = commands::recovery_reset::preparer_reinitialisation(paths, &cle)?;
    drop(cle);
    println!("Clé de récupération acceptée : le coffre est ouvert.");
    println!(
        "Coffre : {} (identifiant {})",
        paths.vault().display(),
        recovery_kit::sheet::identifiant_abrege(prepare.vault_id().as_bytes())
    );

    // 2. Calibration, comme change-mot-de-passe : le keyslot est de toute
    //    façon réécrit, c'est l'occasion naturelle de rafraîchir le coût.
    println!();
    println!("Calibration des paramètres Argon2id sur cette machine (environ 1,5 s)...");
    let argon2 = argon2_calib::calibrate_for_this_machine();
    println!(
        "Paramètres retenus : {} Mio de mémoire, {} passe(s), parallélisme {}.",
        argon2.m_kib / 1024,
        argon2.t,
        argon2.p
    );
    println!();

    // 3. Le nouveau mot de passe, saisi deux fois.
    let nouveau = lire_nouveau_mot_de_passe_maitre(contexte)?;

    println!();
    println!(
        "Réécriture du keyslot, puis vérification qu'il rouvre bien le coffre avant de remplacer \
         le fichier (quelques secondes)..."
    );
    let mut rng = OsRng;
    let rapport = commands::recovery_reset::appliquer_reinitialisation(
        paths,
        prepare,
        nouveau.as_bytes(),
        argon2,
        &mut rng,
    )?;
    drop(nouveau);

    println!();
    println!("Mot de passe maître réinitialisé.");
    annoncer_la_sauvegarde(&rapport, paths);
    annoncer_les_sauvegardes_apres_rotation(
        paths,
        "l'ancien mot de passe maître (celui que vous aviez perdu)",
    );
    println!();
    println!(
        "Si un agent SidVault tourne, il détient encore l'ancien état du coffre : redémarrez-le \
         pour qu'il relise le fichier."
    );
    Ok(())
}

/// Lit la clé de récupération, masquée, et la fait analyser par
/// `sidvault_core::parse_recovery_key` — tolérant à la casse, aux espaces et
/// à l'absence de tirets, comme sur le kit papier.
fn lire_cle_de_recuperation(contexte: &Contexte) -> Result<sidvault_core::RecoveryKey, CliError> {
    let _ = contexte;
    terminal::require_terminal_stdin()?;
    let saisie = terminal::read_masked_with_prompt(
        "Clé de récupération (celle du kit papier, 8 groupes de 7 caractères) : ",
    )?;
    let cle = parse_recovery_key(&saisie)?;
    Ok(cle)
}

/// `sidvault lister-sauvegardes` — les sauvegardes horodatées du coffre, de
/// la plus récente à la plus ancienne.
///
/// **Toujours en mode direct** : cette commande ne manipule que des fichiers,
/// jamais un secret, mais l'agent ne prête aucun message pour ça — inutile
/// d'en créer un pour une lecture de répertoire.
fn run_lister_sauvegardes(contexte: &Contexte, json: bool) -> Result<(), CliError> {
    let liste = commands::backup_restore::lister_sauvegardes(&contexte.paths)?;
    if json {
        // Une ligne, rien d'autre sur la sortie standard : c'est un format
        // de programme, et une phrase de politesse le casserait.
        let texte = serde_json::to_string(&liste).map_err(|e| CliError::Io(e.to_string()))?;
        println!("{texte}");
        return Ok(());
    }
    if liste.is_empty() {
        println!(
            "Aucune sauvegarde dans {}.",
            contexte.paths.backups_dir().display()
        );
        return Ok(());
    }
    println!(
        "{} sauvegarde(s) dans {}, de la plus récente à la plus ancienne :",
        liste.len(),
        contexte.paths.backups_dir().display()
    );
    println!();
    for info in &liste {
        println!(
            "  {}  génération {}  {} Kio",
            info.nom_fichier,
            info.generation,
            info.taille_octets.div_ceil(1024)
        );
    }
    println!();
    println!("Pour en restaurer une : sidvault restaurer-sauvegarde <nom>");
    Ok(())
}

/// `sidvault lister-conflits` : les fichiers de conflit du coffre, du plus
/// récent au plus ancien. **Toujours en mode direct**, comme les sauvegardes :
/// des fichiers, jamais un secret (`sidvault_cli::commands::conflicts`).
fn run_lister_conflits(contexte: &Contexte, json: bool) -> Result<(), CliError> {
    let liste = commands::conflicts::lister_conflits(&contexte.paths)?;
    if json {
        let texte = serde_json::to_string(&liste).map_err(|e| CliError::Io(e.to_string()))?;
        println!("{texte}");
        return Ok(());
    }
    if liste.is_empty() {
        println!("Aucun fichier de conflit : tous les changements ont été écrits.");
        return Ok(());
    }
    println!(
        "{} fichier(s) de conflit, du plus récent au plus ancien :",
        liste.len()
    );
    println!();
    for info in &liste {
        let generation = info
            .generation
            .map_or_else(|| "illisible".to_owned(), |g| format!("génération {g}"));
        println!("  {}  {}", info.nom_fichier, generation);
    }
    println!();
    println!("Pour l'appliquer : sidvault appliquer-conflit <nom>");
    println!("Pour garder le coffre actuel : sidvault ecarter-conflit <nom>");
    Ok(())
}

/// `sidvault appliquer-conflit`, voir `sidvault_cli::commands::conflicts`.
fn run_appliquer_conflit(contexte: &Contexte, nom: &str, oui: bool) -> Result<(), CliError> {
    println!("Application de {nom} comme coffre courant.");
    println!(
        "Le coffre actuel sera d'abord sauvegardé dans {}.",
        contexte.paths.backups_dir().display()
    );
    let confirme = oui
        || terminal::read_yes_no(
            "Continuer ? Les changements faits dans le coffre actuel depuis ce conflit ne seront plus dans le coffre.",
            false,
        )?;
    if !confirme {
        println!("Rien n'a été écrit.");
        return Ok(());
    }
    let rapport = commands::conflicts::appliquer_conflit(&contexte.paths, nom)?;
    println!();
    println!("Coffre remplacé par {nom}.");
    annoncer_la_sauvegarde(&rapport, &contexte.paths);
    println!(
        "Si un agent SidVault tourne, verrouillez-le : il relira le fichier au prochain \
         déverrouillage."
    );
    Ok(())
}

/// `sidvault ecarter-conflit`, voir `sidvault_cli::commands::conflicts`.
fn run_ecarter_conflit(contexte: &Contexte, nom: &str, oui: bool) -> Result<(), CliError> {
    let confirme = oui
        || terminal::read_yes_no(
            "Garder le coffre actuel et ranger ce fichier de conflit dans les sauvegardes ?",
            false,
        )?;
    if !confirme {
        println!("Rien n'a été déplacé.");
        return Ok(());
    }
    let destination = commands::conflicts::ecarter_conflit(&contexte.paths, nom)?;
    println!("Fichier de conflit rangé : {}", destination.display());
    Ok(())
}

/// Déclare une extension auprès du relais.
///
/// L'ordre des contrôles est délibéré : identifiant d'abord, élévation
/// ensuite. Une faute de frappe se dit sans avoir exigé un terminal
/// administrateur, et l'utilisateur corrige sans changer de fenêtre.
fn run_declarer_extension(identifiant: &str, remplacer: bool) -> Result<(), CliError> {
    let Some(origine) = commands::extension::normaliser_identifiant(identifiant) else {
        return Err(CliError::IdentifiantExtensionInvalide);
    };

    if !elevation::processus_eleve() {
        return Err(CliError::ElevationRequise);
    }

    let chemin = commands::extension::chemin_manifeste_installe().map_err(|_| {
        CliError::ManifesteHoteNatif {
            chemin: std::path::PathBuf::from(commands::extension::NOM_MANIFESTE),
            cause: "chemin d'installation introuvable",
        }
    })?;

    use commands::extension::{DeclarationEchec, ErreurManifeste};
    commands::extension::declarer(&chemin, &origine, remplacer).map_err(|echec| {
        let cause = match echec {
            DeclarationEchec::Lecture(_) => "illisible ou absent",
            DeclarationEchec::Manifeste(ErreurManifeste::Illisible) => "ce n'est pas du JSON",
            DeclarationEchec::Manifeste(ErreurManifeste::PasUnObjet) => "ce n'est pas un objet",
            DeclarationEchec::Manifeste(ErreurManifeste::OriginesInvalides) => {
                "sa liste d'autorisation n'est pas un tableau de chaînes"
            }
            DeclarationEchec::Ecriture(_) => "réécriture impossible",
        };
        CliError::ManifesteHoteNatif {
            chemin: chemin.clone(),
            cause,
        }
    })?;

    println!("Extension déclarée : {origine}");
    if remplacer {
        println!("La liste d'autorisation est repartie de zéro : elle ne contient que celle-ci.");
    }
    println!(
        "Fermez complètement le navigateur puis rouvrez-le pour qu'il relise sa liste d'hôtes \
         natifs."
    );
    Ok(())
}

/// `sidvault restaurer-sauvegarde` — remplace le coffre courant par une
/// sauvegarde choisie, après avoir sauvegardé le fichier courant.
///
/// **Toujours en mode direct**, et ne demande aucun facteur de
/// déverrouillage : voir `sidvault_cli::commands::backup_restore` pour ce que
/// cette commande vérifie avant d'écrire quoi que ce soit.
fn run_restaurer_sauvegarde(contexte: &Contexte, nom: &str, oui: bool) -> Result<(), CliError> {
    println!(
        "Restauration de {} comme coffre courant : {}.",
        nom,
        contexte.paths.vault().display()
    );
    println!(
        "Le fichier actuel sera d'abord sauvegardé dans {}, comme avant toute écriture de ce \
         coffre.",
        contexte.paths.backups_dir().display()
    );
    let confirme = oui
        || terminal::read_yes_no(
            "Continuer ? Le coffre actuel sera remplacé par cette sauvegarde.",
            false,
        )?;
    if !confirme {
        println!("Restauration annulée : rien n'a été écrit.");
        return Ok(());
    }

    let rapport = commands::backup_restore::restaurer_sauvegarde(&contexte.paths, nom)?;
    println!();
    println!("Coffre restauré depuis {nom}.");
    annoncer_la_sauvegarde(&rapport, &contexte.paths);
    println!();
    println!(
        "Les facteurs de déverrouillage sont ceux qui étaient valides quand cette sauvegarde a \
         été écrite — pas forcément ceux d'aujourd'hui, si vous avez changé de mot de passe \
         maître depuis."
    );
    println!(
        "Si un agent SidVault tourne, il détient encore l'ancien état du coffre : redémarrez-le \
         pour qu'il relise le fichier."
    );
    Ok(())
}

/// `sidvault renouveler-cle-de-recuperation` — tire une nouvelle clé de
/// récupération et remplace un kit perdu.
///
/// **Toujours en mode direct**, pour les raisons données en tête de ce fichier.
///
/// # Le kit vient avant la confirmation, et la confirmation avant l'écriture
///
/// Exactement comme `init` (voir [`run_init`]) : le nouveau kit apparaît dans
/// une fenêtre native, la confirmation tapée est demandée pendant qu'il est à
/// l'écran, et **rien n'est écrit tant qu'elle n'est pas donnée**. Tant que le
/// fichier n'a pas été remplacé, l'ancienne clé de récupération reste la
/// bonne : c'est ce que le texte affiché dit, plutôt que de laisser deviner à
/// quel instant la bascule a lieu.
fn run_renouveler_cle_de_recuperation(contexte: &Contexte) -> Result<(), CliError> {
    let paths = &contexte.paths;
    println!(
        "Renouvellement de la clé de récupération du coffre {}.",
        paths.vault().display()
    );
    println!(
        "C'est le seul remède à un kit perdu : une clé de récupération n'est pas récupérable \
         depuis le coffre, qui n'en garde que de quoi la vérifier. Il n'y a donc rien à \
         réafficher — il faut en tirer une autre."
    );
    println!(
        "Le contenu du coffre n'est pas rechiffré : seul son keyslot de récupération, 128 octets, \
         est réécrit."
    );
    println!();

    let actuel = lire_mot_de_passe_maitre_avec_invite(contexte, "Mot de passe maître actuel : ")?;
    let mut rng = OsRng;
    let prepare = commands::rotation::preparer_renouvellement(paths, actuel.as_bytes(), &mut rng)?;
    drop(actuel);
    println!("Mot de passe actuel accepté : le coffre est ouvert.");

    let maintenant = time_fmt::now_unix_ms();
    let kit = recovery_kit::Kit::etablir(
        prepare.recovery_key(),
        prepare.keyfile_bytes(),
        prepare.vault_id().as_bytes(),
        maintenant,
    )?;
    rendre_le_kit_pour_impression(contexte, &kit);
    let mut poignee = recovery_kit::afficher(kit, pilote_du_kit(contexte));

    println!();
    println!("=== NOUVEAU KIT DE RÉCUPÉRATION ===");
    println!();
    if poignee.attendre_l_apparition(std::time::Duration::from_secs(10)) {
        println!(
            "Une fenêtre SidVault affiche votre NOUVEAU kit de récupération : la nouvelle clé, le \
             code QR du fichier-clé, et le coffre auquel ils appartiennent."
        );
        println!(
            "Imprimez-la depuis cette fenêtre, ou recopiez la clé à la main sur du papier. Elle \
             reste affichée pendant que vous confirmez ci-dessous."
        );
        println!(
            "Cette clé ne sera plus jamais réaffichée : le coffre n'en garde que de quoi la \
             vérifier, jamais la clé elle-même."
        );
    } else {
        // Même repli que `init`, et pour la même raison : sans fenêtre, la clé
        // doit rester lisible quelque part, même au prix de l'historique du
        // terminal — la perdre serait bien pire.
        println!(
            "La fenêtre du kit n'a pas pu s'ouvrir sur cette machine. La nouvelle clé est donc \
             affichée ici, faute de mieux :"
        );
        println!();
        println!("{}", *encode_recovery_key(prepare.recovery_key()));
        println!();
        println!(
            "ATTENTION : l'historique de ce terminal contient maintenant cette clé en clair. \
             Recopiez-la sur du papier, puis fermez cette fenêtre de terminal."
        );
        println!(
            "Cette clé ne sera plus jamais réaffichée : le coffre n'en garde que de quoi la \
             vérifier, jamais la clé elle-même."
        );
    }
    println!();
    println!(
        "L'ancienne clé de récupération cessera d'ouvrir ce coffre à l'instant où le coffre \
         réécrit prendra la place de l'actuel, c'est-à-dire dès que vous aurez confirmé \
         ci-dessous. Détruisez alors l'ancienne feuille : elle n'ouvrira plus rien."
    );
    println!(
        "Tant que vous n'avez pas confirmé, rien n'est écrit et votre clé actuelle reste la bonne."
    );
    println!();

    attendre_le_pilote_du_kit(contexte);

    let confirmation = terminal::read_line(&format!(
        "Tapez « {} » pour attester que vous détenez ce nouveau kit — imprimé ou recopié — et \
         remplacer la clé de récupération du coffre : ",
        commands::init::CONFIRMATION_TOKEN
    ))?;
    if !commands::init::confirmation_matches(&confirmation) {
        // La fenêtre se referme avec la poignée : rien n'a été écrit, et la
        // nouvelle clé disparaît avec le processus sans avoir jamais existé
        // pour ce coffre.
        return Err(CliError::RenewalNotConfirmed);
    }

    poignee.demander_fermeture();
    let issue_du_kit = poignee.attendre_au_plus(std::time::Duration::from_secs(60));

    println!();
    println!(
        "Réécriture du keyslot, puis vérification que la nouvelle clé rouvre bien le coffre avant \
         de remplacer le fichier (quelques secondes)..."
    );
    let rapport = commands::rotation::valider_renouvellement(paths, prepare, &mut rng)?;

    println!();
    println!("Clé de récupération remplacée. L'ancienne n'ouvre plus ce coffre.");
    annoncer_la_sauvegarde(&rapport, paths);
    // Même exposition, même raisonnement que pour le mot de passe maître : une
    // sauvegarde antérieure s'ouvre encore avec l'ancienne clé de récupération,
    // qui ouvre le coffre à elle seule.
    annoncer_les_sauvegardes_apres_rotation(paths, "l'ancienne clé de récupération");
    println!();
    annoncer_le_sort_du_kit(&issue_du_kit, "La clé de récupération est remplacée");
    println!(
        "Détruisez l'ancienne feuille de récupération : elle ne donne plus accès à rien, mais la \
         garder ferait croire le contraire."
    );
    println!(
        "Votre mot de passe maître et votre fichier-clé sont inchangés : ils ouvrent toujours ce \
         coffre."
    );
    println!(
        "Si un agent SidVault tourne, redémarrez-le : il ne lit le fichier coffre qu'à son \
         démarrage."
    );
    Ok(())
}

/// Dit ce qu'il est advenu de l'ancien fichier coffre.
///
/// Une sauvegarde ratée n'empêche pas l'écriture (`crate::atomic_write`,
/// `docs/design.md` §4.6) : elle doit donc se dire, sans quoi l'utilisateur
/// croirait disposer d'un retour en arrière qui n'existe pas.
fn annoncer_la_sauvegarde(rapport: &atomic_write::WriteReport, paths: &VaultPaths) {
    if !rapport.had_previous {
        return;
    }
    if rapport.backup_ok {
        println!(
            "Le coffre d'avant cette opération est sauvegardé dans {} : il s'ouvre encore avec vos \
             anciens facteurs, si vous en avez besoin.",
            paths.backups_dir().display()
        );
    } else {
        println!(
            "ATTENTION : la sauvegarde du coffre d'avant cette opération dans {} a échoué. \
             L'écriture a bien abouti et le coffre est intact, mais il n'y a pas de copie de \
             l'état précédent.",
            paths.backups_dir().display()
        );
    }
    if rapport.backups_pruned > 0 {
        println!(
            "{} sauvegarde(s) trop ancienne(s) ont été retirées de ce dossier au passage : la \
             rotation n'en garde que les {DEFAULT_MAX_COUNT} plus récentes, et rien de plus vieux \
             que {} jours.",
            rapport.backups_pruned,
            DEFAULT_MAX_AGE_MS / 86_400_000
        );
    }
}

/// Dit ce que deviennent les sauvegardes existantes après la rotation d'un
/// facteur de déverrouillage.
///
/// # Pourquoi ce message existe
///
/// Une sauvegarde reste ouvrable avec les facteurs qui étaient valides à
/// l'instant où elle a été écrite. Quelqu'un qui change son mot de passe maître
/// **parce que l'ancien a fui** doit savoir que chaque sauvegarde antérieure au
/// changement est encore une copie complète et lisible de son coffre derrière
/// le mot de passe qui a fui. Le taire laisserait croire que la rotation a
/// refermé quelque chose qu'elle n'a pas refermé.
///
/// # Pourquoi rien n'est supprimé ici, et pourquoi ce n'est même pas proposé
///
/// **Ne transformez pas ce message en suppression, ni en question.** La
/// tentation est réelle et elle est fausse pour deux raisons qui tiennent
/// ensemble :
///
/// 1. **Le moment est le pire possible.** L'instant qui suit une réécriture du
///    coffre est exactement celui où les sauvegardes peuvent être la seule
///    copie intacte, si quelque chose clochait dans le fichier tout juste
///    écrit. Les détruire là échangerait une exposition contre une perte
///    irréversible.
/// 2. **Une invite serait pire qu'une suppression silencieuse.** Elle
///    arriverait juste après deux saisies de mot de passe, au moment où son
///    propriétaire est le moins disponible pour juger, et la réponse « oui »
///    ne se reprend pas.
///
/// Le fait est donc énoncé, le chemin donné, la décision laissée à son
/// propriétaire — qui peut supprimer ces fichiers lui-même une fois sûr du
/// coffre réécrit. La rotation bornée
/// (`sidvault_core::vault::backup`) les fera de toute façon disparaître
/// d'elle-même au fil des écritures suivantes.
fn annoncer_les_sauvegardes_apres_rotation(paths: &VaultPaths, ancien_facteur: &str) {
    println!();
    println!(
        "Ce qu'il faut savoir sur vos sauvegardes : celles qui existent déjà s'ouvrent toujours \
         avec {ancien_facteur}. Elles portent le keyslot d'avant cette opération, que la rotation \
         n'a réécrit que dans le fichier courant. Elles sont dans {}.",
        paths.backups_dir().display()
    );
    println!(
        "Si vous avez fait cette rotation parce que ce facteur avait fui, traitez donc ces copies \
         comme des copies complètes de votre coffre derrière le facteur qui a fui."
    );
    println!(
        "SidVault ne les supprime pas, et ne vous propose pas de le faire : elles sont peut-être la \
         seule copie intacte si quelque chose clochait dans le fichier qui vient d'être écrit, et \
         les détruire à l'instant même où le coffre a été réécrit serait le plus mauvais moment \
         imaginable. À vous de les supprimer quand vous serez sûr du coffre réécrit."
    );
    println!(
        "Sinon, elles partiront d'elles-mêmes : la rotation ne garde que les {DEFAULT_MAX_COUNT} \
         sauvegardes les plus récentes, et rien de plus vieux que {} jours.",
        DEFAULT_MAX_AGE_MS / 86_400_000
    );
}

/// Lit le nouveau mot de passe maître, deux fois, dans une invite masquée.
///
/// Même règle et même exception de vérification que
/// [`lire_mot_de_passe_maitre`] : la branche `devtest` n'existe pas dans le
/// binaire livré, où seule une invite masquée d'un vrai terminal est acceptée.
fn lire_nouveau_mot_de_passe_maitre(contexte: &Contexte) -> Result<Zeroizing<String>, CliError> {
    #[cfg(feature = "devtest")]
    if let Some(valeur) = &contexte.nouveau_mot_de_passe_de_test {
        return Ok(Zeroizing::new(valeur.clone()));
    }
    let _ = contexte;
    master_password::read_with_confirmation(
        "Nouveau mot de passe maître : ",
        "Confirmez le nouveau mot de passe maître : ",
    )
}

/// Rend la feuille à la résolution d'une page imprimée, si un harnais de
/// vérification l'a demandé. Sans la fonctionnalité `devtest`, ne fait rien —
/// **le binaire livré n'écrit jamais le kit dans un fichier**
/// (`sidvault_cli::recovery_kit::draw`).
fn rendre_le_kit_pour_impression(contexte: &Contexte, kit: &recovery_kit::Kit) {
    #[cfg(feature = "devtest")]
    if let Some(chemin) = &contexte.kit_rendu_impression {
        // A4 à 300 points par pouce : 8,27 × 11,69 pouces.
        match recovery_kit::devtest::rendre_pour_impression(kit, 2_480, 3_508, chemin) {
            Ok(()) => eprintln!(
                "[pilote-kit] rendu d'impression écrit dans {}",
                chemin.display()
            ),
            Err(raison) => eprintln!("[pilote-kit] rendu d'impression impossible : {raison}"),
        }
    }
    #[cfg(not(feature = "devtest"))]
    {
        let _ = (contexte, kit);
    }
}

/// Point d'accroche de vérification de la fenêtre du kit.
///
/// Toujours `None` dans le binaire livré : la fonction et le champ qu'elle lit
/// n'existent pas sans la fonctionnalité `devtest`
/// (`sidvault_cli::recovery_kit::devtest`).
fn pilote_du_kit(contexte: &Contexte) -> Option<recovery_kit::window::Pilote> {
    #[cfg(feature = "devtest")]
    {
        let action = contexte
            .kit_action
            .as_deref()
            .and_then(recovery_kit::devtest::Action::depuis_le_nom);
        if contexte.kit_capture.is_none() && action.is_none() {
            return None;
        }
        Some(
            recovery_kit::devtest::Pilotage {
                capture: contexte.kit_capture.clone(),
                action: action.unwrap_or(recovery_kit::devtest::Action::Rien),
                termine: Arc::clone(&contexte.kit_pilote_termine),
            }
            .en_pilote(),
        )
    }
    #[cfg(not(feature = "devtest"))]
    {
        let _ = contexte;
        None
    }
}

/// Attend que le point d'accroche de vérification ait fini ses gestes avant de
/// demander la confirmation, pour ne pas fermer la fenêtre sous ses pieds.
/// Sans la fonctionnalité `devtest`, ne fait rien.
fn attendre_le_pilote_du_kit(contexte: &Contexte) {
    #[cfg(feature = "devtest")]
    {
        if contexte.kit_capture.is_none() && contexte.kit_action.is_none() {
            return;
        }
        let debut = std::time::Instant::now();
        while !contexte
            .kit_pilote_termine
            .load(std::sync::atomic::Ordering::Acquire)
        {
            if debut.elapsed() > std::time::Duration::from_secs(120) {
                eprintln!("[pilote-kit] délai dépassé, poursuite sans attendre");
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }
    #[cfg(not(feature = "devtest"))]
    let _ = contexte;
}

fn run_list(contexte: &Contexte) -> Result<(), CliError> {
    let resume = match ouvrir_le_transport(contexte) {
        Some(mut session) => {
            deverrouiller_par_l_agent(&mut session, contexte)?;
            agent::session::resume_pour_affichage(&session.list_entries()?)
        }
        None => {
            let vault = ouvrir_en_direct(contexte)?;
            commands::list::summarize(&vault)
        }
    };
    afficher_liste(&resume);
    Ok(())
}

fn run_show(contexte: &Contexte, selecteur: &str, afficher: bool) -> Result<(), CliError> {
    let entree = match ouvrir_le_transport(contexte) {
        Some(mut session) => {
            deverrouiller_par_l_agent(&mut session, contexte)?;
            let entrees = session.list_entries()?;
            let choisie = resoudre_par_l_agent(&entrees, selecteur)?;
            session.show_entry(&entrees[choisie])?
        }
        None => {
            let vault = ouvrir_en_direct(contexte)?;
            let maintenant = time_fmt::now_unix_secs();
            commands::show::show(&vault, selecteur, maintenant)?
        }
    };
    afficher_entree(&entree, afficher);
    Ok(())
}

fn run_add(contexte: &Contexte, generer: bool, longueur: Option<usize>) -> Result<(), CliError> {
    let id = match ouvrir_le_transport(contexte) {
        Some(mut session) => {
            deverrouiller_par_l_agent(&mut session, contexte)?;
            let champs = saisir_ajout(generer, longueur, |n| session.generate_password(n))?;
            session.create_entry(champs)?
        }
        None => {
            let mut vault = ouvrir_en_direct(contexte)?;
            let champs = saisir_ajout(generer, longueur, |n| {
                commands::generate::password(n, &mut OsRng)
            })?;
            let mut rng = OsRng;
            let maintenant = time_fmt::now_unix_ms();
            let id = commands::add::add(&mut vault, champs, maintenant, &mut rng)?;
            vault_ops::save(&contexte.paths, &mut vault, &mut rng)?;
            selector::id_hex(&id)
        }
    };
    println!("Entrée ajoutée : {id}");
    Ok(())
}

/// Toujours en mode direct : voir la documentation de `Commande::AddWallet`.
/// L'adresse et la note suivent le chemin ordinaire ; la phrase mnémonique,
/// proposée ensuite, n'est écrite que si l'utilisateur l'a effectivement
/// saisie — une entrée de portefeuille peut exister sans graine enregistrée.
fn run_add_wallet(contexte: &Contexte, fenetre: bool, sans_controle: bool) -> Result<(), CliError> {
    if fenetre {
        let mut vault = match wallet_window::ouverture::afficher(&contexte.paths)? {
            Some(vault) => vault,
            None => return Err(CliError::FenetrePortefeuilleAnnulee),
        };
        return match wallet_window::ajout::afficher(&mut vault, &contexte.paths, sans_controle)? {
            true => Ok(()),
            false => Err(CliError::FenetrePortefeuilleAnnulee),
        };
    }
    let mut vault = ouvrir_en_direct(contexte)?;

    let titre = terminal::read_line("Titre : ")?;
    let adresse = terminal::read_line("Adresse publique (optionnelle) : ")?;
    let note = terminal::read_line("Note (optionnelle) : ")?;
    let champs = WalletFields {
        title: titre,
        address: adresse,
        note,
    };

    let mut rng = OsRng;
    let maintenant = time_fmt::now_unix_ms();
    let id = commands::wallet::add_wallet(&mut vault, champs, maintenant, &mut rng)?;
    vault_ops::save(&contexte.paths, &mut vault, &mut rng)?;
    println!("Portefeuille ajouté : {}", selector::id_hex(&id));

    if terminal::read_yes_no(
        "Enregistrer la phrase mnémonique maintenant ? (recommandé)",
        true,
    )? {
        enregistrer_la_graine(contexte, &vault, id, sans_controle)?;
    } else {
        println!(
            "Aucune graine enregistrée. Utilisez « sidvault reveal-wallet-seed » plus tard pour \
             en ajouter une — elle n'est jamais demandée par un autre chemin."
        );
    }
    Ok(())
}

/// Lit, valide et enregistre la phrase mnémonique d'une entrée déjà créée.
///
/// Le mot de passe maître a déjà prouvé l'accès (`vault` est déjà ouvert) :
/// aucune seconde invite n'est demandée ici, cohérent avec le reste du CLI
/// qui ne redemande jamais un facteur déjà fourni dans la même invocation.
fn enregistrer_la_graine(
    contexte: &Contexte,
    vault: &sidvault_core::UnlockedVault,
    id: sidvault_core::model::EntryId,
    sans_controle: bool,
) -> Result<(), CliError> {
    #[cfg(feature = "devtest")]
    let ligne = match &contexte.graine_de_test {
        Some(valeur) => Zeroizing::new(valeur.clone()),
        None => terminal::read_masked(
            "Phrase mnémonique (12, 15, 18, 21 ou 24 mots séparés par des espaces) : ",
        )?,
    };
    #[cfg(not(feature = "devtest"))]
    let ligne = terminal::read_masked(
        "Phrase mnémonique (12, 15, 18, 21 ou 24 mots séparés par des espaces) : ",
    )?;

    let mots: Vec<String> = ligne.split_whitespace().map(|m| m.to_lowercase()).collect();
    let graine = if sans_controle {
        sidvault_core::wallet_seed::WalletSeed::parse_sans_controle(mots)?
    } else {
        sidvault_core::wallet_seed::WalletSeed::parse(mots)?
    };
    if sans_controle {
        println!(
            "Somme de contrôle BIP-39 non vérifiée, à votre demande : cette phrase est \
             enregistrée telle quelle. SidVault ne peut pas dire si elle est correcte."
        );
    }

    let mut magasin = vault_ops::load_wallet_seeds(&contexte.paths, vault)?;
    magasin.set(id, graine);
    let mut rng = OsRng;
    vault_ops::save_wallet_seeds(&contexte.paths, vault, &magasin, &mut rng)?;

    println!(
        "Graine enregistrée, hors du fichier coffre principal (« {} »). Récupérable uniquement \
         par « sidvault reveal-wallet-seed », jamais par l'agent ni par sidvault-ui.",
        contexte.paths.wallet_seeds().display()
    );
    Ok(())
}

/// Toujours en mode direct : voir la documentation de `Commande::RevealWalletSeed`.
///
/// Copiée au presse-papiers par défaut, avec effacement automatique — même
/// mécanisme que `sidvault show` pour un mot de passe
/// (`clipboard::copy_excluded` puis `clipboard::schedule_clear`) — plutôt
/// qu'imprimée sur la sortie standard, où l'historique de défilement du
/// terminal la conserverait indéfiniment. `--afficher` retrouve l'ancien
/// comportement pour qui préfère recopier à la main plutôt que coller.
/// `--fenetre` ouvre à la place une fenêtre native séparée, comme le kit de
/// récupération (`sidvault_cli::wallet_window::revelation`) : l'affichage en
/// clair y est borné à la durée de vie de la fenêtre, là où l'historique de
/// défilement d'une console conserverait la phrase indéfiniment.
fn run_reveal_wallet_seed(
    contexte: &Contexte,
    selecteur: &str,
    afficher: bool,
    fenetre: bool,
    sans_controle: bool,
    ancienne: Option<usize>,
) -> Result<(), CliError> {
    use wallet_window::revelation::Mode;
    if fenetre {
        let vault = match wallet_window::ouverture::afficher(&contexte.paths)? {
            Some(vault) => vault,
            None => return Err(CliError::FenetrePortefeuilleAnnulee),
        };
        // Le sélecteur est résolu **après** l'écran d'ouverture : celui-ci ne
        // connaît pas l'entrée visée, et il n'y a pas d'index à consulter
        // avant que le coffre ne soit déchiffré. Un sélecteur qui ne désigne
        // rien est donc rapporté sur le terminal, une fois la fenêtre
        // refermée — pas dans une fenêtre qui ne saurait qu'en faire.
        let id = selector::resolve(vault.list(), selecteur)?.id;
        let mode = ancienne.map_or(Mode::Normal, Mode::Ancienne);
        return match wallet_window::revelation::afficher_en_mode(
            &vault,
            &contexte.paths,
            id,
            sans_controle,
            mode,
        )? {
            true => Ok(()),
            false => Err(CliError::FenetrePortefeuilleAnnulee),
        };
    }
    let vault = ouvrir_en_direct(contexte)?;
    let entree = selector::resolve(vault.list(), selecteur)?;
    let id = entree.id;
    let titre = entree.title.clone();

    let magasin = vault_ops::load_wallet_seeds(&contexte.paths, &vault)?;
    let anciennes = magasin.anciennes(&id);
    let montree = match ancienne {
        None => magasin.get(&id),
        Some(rang) => Some(
            anciennes
                .len()
                .checked_sub(rang)
                .filter(|_| rang >= 1)
                .and_then(|position| anciennes.get(position))
                .ok_or(CliError::AncienneGraineIntrouvable)?
                .graine(),
        ),
    };
    let Some(graine) = montree else {
        // Pas d'erreur sèche : une entrée sans graine (déclinée à la
        // création, ou dont l'enregistrement a échoué — mot mal saisi, par
        // exemple) est un état normal, pas une anomalie. Proposer de
        // l'enregistrer ici évite qu'une seule occasion manquée à la
        // création ne devienne définitive faute d'un second point d'entrée.
        drop(magasin);
        println!("Aucune graine n'est enregistrée pour « {titre} ».");
        if terminal::read_yes_no("En enregistrer une maintenant ?", true)? {
            enregistrer_la_graine(contexte, &vault, id, sans_controle)?;
        }
        return Ok(());
    };

    let phrase = graine.words().join(" ");

    if afficher {
        eprintln!("Avertissement : la phrase mnémonique est affichée en clair ci-dessous.");
        println!("Phrase mnémonique de « {titre} » :");
        for (position, mot) in graine.words().iter().enumerate() {
            println!("{:>2}. {mot}", position + 1);
        }
    } else {
        match clipboard::copy_excluded(&phrase) {
            Ok(_) => match clipboard::schedule_clear(&phrase) {
                Ok(()) => println!(
                    "Phrase mnémonique de « {titre} » copiée dans le presse-papiers \
                     (effacement automatique dans {}s).",
                    clipboard::CLEAR_AFTER_SECS
                ),
                Err(e) => println!(
                    "Phrase copiée dans le presse-papiers, mais son effacement automatique \
                     n'a pas pu être programmé ({e}) : videz le presse-papiers vous-même après \
                     usage."
                ),
            },
            Err(e) => {
                eprintln!("Avertissement : {e}. Utilisez --afficher pour la voir directement.");
                return Ok(());
            }
        }
    }

    println!(
        "Cette phrase donne un accès complet aux fonds du portefeuille. Ne la partagez jamais, \
         ne la saisissez que sur un appareil de confiance."
    );
    if ancienne.is_none() && !anciennes.is_empty() {
        println!("Anciennes phrases gardées (« --ancienne <rang> » pour en voir une) :");
        for (rang, ancienne) in anciennes.iter().rev().enumerate() {
            println!(
                "  {}. remplacée le {}",
                rang + 1,
                time_fmt::format_compact_utc(ancienne.remplacee_le() as i64)
            );
        }
    }
    Ok(())
}

/// `sidvault remplacer-graine` : la phrase actuelle passe dans l'historique
/// du portefeuille, jamais supprimée
/// (`docs/conception/specs/2026-12-18-portefeuilles-historique-design.md`).
fn run_remplacer_graine(
    contexte: &Contexte,
    selecteur: &str,
    fenetre: bool,
    sans_controle: bool,
) -> Result<(), CliError> {
    use sidvault_core::wallet_seed::MAX_ANCIENNES;
    if fenetre {
        let vault = match wallet_window::ouverture::afficher(&contexte.paths)? {
            Some(vault) => vault,
            None => return Err(CliError::FenetrePortefeuilleAnnulee),
        };
        let id = selector::resolve(vault.list(), selecteur)?.id;
        let magasin = vault_ops::load_wallet_seeds(&contexte.paths, &vault)?;
        let existe = magasin.get(&id).is_some();
        let plein = magasin.anciennes(&id).len() >= MAX_ANCIENNES;
        drop(magasin);
        if !existe {
            boite_de_message(
                TITRE_REMPLACEMENT,
                "Ce portefeuille n'a pas encore de phrase : utilisez « Révéler la phrase » pour en \
                 enregistrer une.",
                true,
            );
            return Err(CliError::FenetrePortefeuilleAnnulee);
        }
        if plein {
            boite_de_message(
                TITRE_REMPLACEMENT,
                "Ce portefeuille garde déjà 10 anciennes phrases : le remplacement est refusé, \
                 rien n'a été supprimé.",
                true,
            );
            return Err(CliError::Core(sidvault_core::Error::HistoriqueGrainePlein));
        }
        if !confirmer_en_fenetre(
            TITRE_REMPLACEMENT,
            "La phrase actuelle de ce portefeuille sera gardée dans son historique, jamais \
             supprimée. Vous pourrez la revoir avec « Révéler la phrase ».\n\nSaisir la \
             nouvelle phrase ?",
        ) {
            return Err(CliError::FenetrePortefeuilleAnnulee);
        }
        return match wallet_window::revelation::afficher_en_mode(
            &vault,
            &contexte.paths,
            id,
            sans_controle,
            wallet_window::revelation::Mode::Remplacer,
        )? {
            true => Ok(()),
            false => Err(CliError::FenetrePortefeuilleAnnulee),
        };
    }

    let vault = ouvrir_en_direct(contexte)?;
    let entree = selector::resolve(vault.list(), selecteur)?;
    let id = entree.id;
    let titre = entree.title.clone();
    let mut magasin = vault_ops::load_wallet_seeds(&contexte.paths, &vault)?;
    if magasin.get(&id).is_none() {
        println!(
            "Aucune phrase n'est enregistrée pour « {titre} » : utilisez « sidvault \
             reveal-wallet-seed » pour en enregistrer une."
        );
        return Ok(());
    }
    if magasin.anciennes(&id).len() >= MAX_ANCIENNES {
        return Err(CliError::Core(sidvault_core::Error::HistoriqueGrainePlein));
    }
    println!(
        "La phrase actuelle de « {titre} » sera gardée dans son historique, jamais supprimée."
    );
    if !terminal::read_yes_no("Saisir la nouvelle phrase ?", true)? {
        return Ok(());
    }
    #[cfg(feature = "devtest")]
    let ligne = match &contexte.graine_de_test {
        Some(valeur) => Zeroizing::new(valeur.clone()),
        None => terminal::read_masked(INVITE_NOUVELLE_PHRASE)?,
    };
    #[cfg(not(feature = "devtest"))]
    let ligne = terminal::read_masked(INVITE_NOUVELLE_PHRASE)?;
    let mots: Vec<String> = ligne.split_whitespace().map(|m| m.to_lowercase()).collect();
    drop(ligne);
    let graine = if sans_controle {
        sidvault_core::wallet_seed::WalletSeed::parse_sans_controle(mots)?
    } else {
        sidvault_core::wallet_seed::WalletSeed::parse(mots)?
    };
    magasin.remplacer(id, graine, time_fmt::now_unix_ms().max(0) as u64)?;
    let mut rng = OsRng;
    vault_ops::save_wallet_seeds(&contexte.paths, &vault, &magasin, &mut rng)?;
    println!("Phrase remplacée. L'ancienne est gardée dans l'historique du portefeuille.");
    Ok(())
}

/// Invite de saisie de la nouvelle phrase, au terminal.
const INVITE_NOUVELLE_PHRASE: &str =
    "Nouvelle phrase mnémonique (12, 15, 18, 21 ou 24 mots séparés par des espaces) : ";

/// Titre des boîtes natives du remplacement de phrase.
const TITRE_REMPLACEMENT: &str = "SidVault : remplacer la phrase";

/// Boîte native Oui/Non, « Non » par défaut. Vrai seulement sur « Oui ».
fn confirmer_en_fenetre(titre: &str, texte: &str) -> bool {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        MessageBoxW, IDYES, MB_DEFBUTTON2, MB_ICONQUESTION, MB_SETFOREGROUND, MB_YESNO,
    };
    let large = |s: &str| {
        s.encode_utf16()
            .chain(std::iter::once(0))
            .collect::<Vec<u16>>()
    };
    let (titre, texte) = (large(titre), large(texte));
    // SAFETY: deux chaînes larges terminées par zéro, vivantes pendant l'appel ;
    // aucune fenêtre parente.
    let reponse = unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            texte.as_ptr(),
            titre.as_ptr(),
            MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2 | MB_SETFOREGROUND,
        )
    };
    reponse == IDYES
}

/// Vérifie une phrase contre celle enregistrée, sans jamais l'afficher.
///
/// Le candidat est lu par `parse_sans_controle`, délibérément : cette
/// commande n'écrit rien, une phrase dont la somme de contrôle échoue ne
/// correspondra tout simplement pas, et le contrôle n'apporterait donc
/// aucune protection ici. En échange, une graine enregistrée avec
/// `--sans-controle` se vérifie normalement, sans répéter l'échappatoire.
fn run_verify_wallet_seed(
    contexte: &Contexte,
    selecteur: &str,
    fenetre: bool,
) -> Result<(), CliError> {
    if fenetre {
        let vault = match wallet_window::ouverture::afficher(&contexte.paths)? {
            Some(vault) => vault,
            None => return Err(CliError::FenetrePortefeuilleAnnulee),
        };
        // Le sélecteur est résolu **après** l'écran d'ouverture, comme pour
        // la révélation : il n'y a pas d'index à consulter avant que le
        // coffre ne soit déchiffré.
        let id = selector::resolve(vault.list(), selecteur)?.id;
        // Le booléen rendu par la fenêtre dit si la comparaison a **pu**
        // avoir lieu, jamais son verdict — voir la documentation de
        // `wallet_window::verification::afficher`. Il suit donc la même
        // règle de codes de sortie que le chemin terminal ci-dessous : `0`
        // dès qu'un verdict a été montré, quel qu'il soit, et non nul quand
        // rien n'a été comparé.
        return match wallet_window::verification::afficher(&vault, &contexte.paths, id)? {
            true => Ok(()),
            false => Err(CliError::FenetrePortefeuilleAnnulee),
        };
    }

    let vault = ouvrir_en_direct(contexte)?;
    let entree = selector::resolve(vault.list(), selecteur)?;
    let id = entree.id;
    let titre = entree.title.clone();

    let magasin = vault_ops::load_wallet_seeds(&contexte.paths, &vault)?;

    #[cfg(feature = "devtest")]
    let ligne = match &contexte.graine_de_test {
        Some(valeur) => Zeroizing::new(valeur.clone()),
        None => terminal::read_masked("Phrase à vérifier (elle ne sera pas affichée) : ")?,
    };
    #[cfg(not(feature = "devtest"))]
    let ligne = terminal::read_masked("Phrase à vérifier (elle ne sera pas affichée) : ")?;

    let mots: Vec<String> = ligne.split_whitespace().map(|m| m.to_lowercase()).collect();
    drop(ligne);
    let candidate = sidvault_core::wallet_seed::WalletSeed::parse_sans_controle(mots)?;

    match magasin.verifie(&id, &candidate) {
        // Le verdict s'affiche et ne franchit pas le code de sortie : voir la
        // documentation de `Commande::VerifyWalletSeed`. Les deux issues
        // rendent donc `Ok(())`.
        Some(true) => {
            println!("Cette phrase est bien celle enregistrée pour « {titre} ».");
            Ok(())
        }
        Some(false) => {
            println!(
                "Cette phrase n'est PAS celle enregistrée pour « {titre} ». Rien n'a été \
                 modifié, et la phrase enregistrée n'a pas été affichée."
            );
            Ok(())
        }
        // Ici, en revanche, la comparaison n'a pas pu avoir lieu : c'est bien
        // un échec, et le code de sortie le dit.
        None => {
            println!("Aucune graine n'est enregistrée pour « {titre} » : rien à vérifier.");
            Err(sidvault_core::Error::WalletSeedNotFound.into())
        }
    }
}

fn run_edit(contexte: &Contexte, selecteur: &str) -> Result<(), CliError> {
    match ouvrir_le_transport(contexte) {
        Some(mut session) => run_edit_agent(&mut session, contexte, selecteur),
        None => run_edit_direct(contexte, selecteur),
    }
}

fn run_edit_agent(
    session: &mut AgentSession,
    contexte: &Contexte,
    selecteur: &str,
) -> Result<(), CliError> {
    deverrouiller_par_l_agent(session, contexte)?;
    let entrees = session.list_entries()?;
    let choisie = &entrees[resoudre_par_l_agent(&entrees, selecteur)?];

    // Une entrée qui possède déjà un générateur TOTP est éditée en mode
    // direct, même quand l'agent est joignable. La faille est en lecture, pas
    // en écriture : `TotpDraft` transporte bien le nombre de chiffres, le pas
    // et la fonction de condensation, mais `RevealSecret { TotpSeed }` ne rend
    // que la graine — aucun message de cette ossature ne permet de relire les
    // paramètres d'un générateur existant. Les réécrire aux valeurs standard
    // casserait un générateur importé d'une URI `otpauth://` à huit chiffres
    // ou en SHA-256, et l'utilisateur ne le découvrirait qu'au moment de se
    // connecter, son second facteur déjà perdu. Le mode direct ouvre le
    // coffre et conserve le générateur tel quel : il coûte une invite de mot
    // de passe, moins cher qu'un facteur d'authentification à rétablir.
    if choisie.has_totp {
        println!(
            "Cette entrée possède un générateur TOTP : modification en mode direct, pour \
             conserver ses paramètres d'origine que le protocole de l'agent ne sait pas relire."
        );
        return run_edit_direct(contexte, selecteur);
    }

    let mot_de_passe = session
        .reveal(&choisie.id, SecretField::Password, RevealReason::Display)?
        .map(|m| (*m).clone())
        .unwrap_or_default();
    let note = session
        .reveal(&choisie.id, SecretField::Note, RevealReason::Display)?
        .map(|n| (*n).clone())
        .unwrap_or_default();

    let actuel = ValeursActuelles {
        title: choisie.title.clone(),
        username: choisie.username.clone().unwrap_or_default(),
        url: choisie.urls.first().cloned().unwrap_or_default(),
        password: mot_de_passe,
        note,
        totp_present: choisie.has_totp,
    };
    // `totp_laisse_vide` ne sert pas ici : le garde ci-dessus a renvoyé en
    // mode direct toute entrée possédant déjà un générateur, donc il n'y a
    // jamais rien à conserver sur ce chemin. Un générateur **nouvellement**
    // saisi voyage dans `champs.totp_secret` avec ses paramètres complets,
    // l'écriture ne perdant rien.
    let (champs, _totp_laisse_vide) = saisir_edition(&actuel)?;
    debug_assert!(
        !choisie.has_totp,
        "une entrée à générateur TOTP ne doit jamais être éditée en mode agent"
    );

    let id = session.update_entry(&choisie.id, champs, None)?;
    println!("Entrée modifiée : {id}");
    Ok(())
}

fn run_edit_direct(contexte: &Contexte, selecteur: &str) -> Result<(), CliError> {
    let mut vault = ouvrir_en_direct(contexte)?;

    let existante = selector::resolve(vault.list(), selecteur)?.clone();
    let secret_existant = vault.reveal(&existante.id)?;

    let actuel = ValeursActuelles {
        title: existante.title.clone(),
        username: existante.username.clone().unwrap_or_default(),
        url: existante.urls.first().cloned().unwrap_or_default(),
        password: secret_existant.password.clone().unwrap_or_default(),
        note: secret_existant.note.clone().unwrap_or_default(),
        totp_present: secret_existant.totp.is_some(),
    };
    let (champs, totp_laisse_vide) = saisir_edition(&actuel)?;

    let mut rng = OsRng;
    let maintenant = time_fmt::now_unix_ms();
    let id = commands::edit::edit(&mut vault, selecteur, champs, maintenant, &mut rng)?;

    // `commands::edit::edit` ne connaît que la saisie brute : une saisie
    // vide y efface le générateur TOTP. Ici, dans la couche interactive, une
    // saisie vide signifie au contraire « conserver l'existant » — c'est
    // cette politique d'édition, propre à l'invite, qui restaure le
    // générateur d'origine après coup si l'utilisateur n'a rien tapé. Le mode
    // direct le restaure **intégralement**, paramètres compris, là où le mode
    // agent n'en récupère que la graine.
    if totp_laisse_vide && actuel.totp_present {
        if let Some(meta) = vault.list().iter().find(|m| m.id == id).cloned() {
            let mut secret_a_jour = vault.reveal(&id)?;
            secret_a_jour.totp = secret_existant.totp.clone();
            vault.upsert(meta, &secret_a_jour, maintenant, &mut rng)?;
        }
    }

    vault_ops::save(&contexte.paths, &mut vault, &mut rng)?;
    println!("Entrée modifiée : {}", selector::id_hex(&id));
    Ok(())
}

fn run_remove(contexte: &Contexte, selecteur: &str, oui: bool) -> Result<(), CliError> {
    let titre_supprime = match ouvrir_le_transport(contexte) {
        Some(mut session) => {
            deverrouiller_par_l_agent(&mut session, contexte)?;
            let entrees = session.list_entries()?;
            let choisie = &entrees[resoudre_par_l_agent(&entrees, selecteur)?];
            // Une entrée de portefeuille porte une graine dans un fichier
            // que l'agent ne sait pas lire (`sidvault_core::wallet_seed`) :
            // la supprimer par le pipe laisserait cette graine orpheline sur
            // le disque, l'utilisateur croyant à tort l'avoir effacée. Même
            // schéma que le TOTP dans `run_edit_agent` : redirection en mode
            // direct plutôt qu'une suppression partielle.
            if choisie.kind == sidvault_proto::response::EntryKindWire::CryptoWallet {
                println!(
                    "Cette entrée est un portefeuille crypto : suppression en mode direct, pour \
                     effacer aussi sa graine, que l'agent ne sait pas lire."
                );
                return run_remove_direct(contexte, selecteur, oui);
            }
            confirmer_suppression(&choisie.title, oui)?;
            session.delete_entry(&choisie.id)?;
            choisie.title.clone()
        }
        None => return run_remove_direct(contexte, selecteur, oui),
    };
    println!("Entrée supprimée : {titre_supprime}");
    Ok(())
}

/// Suppression en mode direct : la seule qui puisse aussi effacer la graine
/// d'un portefeuille, puisque l'agent ne sait pas lire
/// `sidvault_core::wallet_seed`.
fn run_remove_direct(contexte: &Contexte, selecteur: &str, oui: bool) -> Result<(), CliError> {
    let mut vault = ouvrir_en_direct(contexte)?;
    let cible = selector::resolve(vault.list(), selecteur)?.clone();
    confirmer_suppression(&cible.title, oui)?;
    commands::remove::remove(&mut vault, selecteur)?;
    let mut rng = OsRng;
    vault_ops::save(&contexte.paths, &mut vault, &mut rng)?;

    if cible.kind == sidvault_core::model::EntryKind::CryptoWallet {
        let mut magasin = vault_ops::load_wallet_seeds(&contexte.paths, &vault)?;
        if magasin.get(&cible.id).is_some() {
            magasin.remove(&cible.id);
            vault_ops::save_wallet_seeds(&contexte.paths, &vault, &magasin, &mut rng)?;
        }
    }

    println!("Entrée supprimée : {}", cible.title);
    Ok(())
}

fn confirmer_suppression(titre: &str, oui: bool) -> Result<(), CliError> {
    let confirme = oui
        || terminal::read_yes_no(
            &format!("Supprimer « {titre} » ? Cette action est irréversible."),
            false,
        )?;
    if confirme {
        Ok(())
    } else {
        Err(CliError::RemovalNotConfirmed)
    }
}

/// `sidvault generate` — passe par l'agent quand il y en a un, sans jamais
/// exiger de déverrouillage : la génération n'a besoin d'aucune donnée du
/// coffre, et l'agent la sert coffre verrouillé (`sidvault_proto::policy`).
/// Cette commande ne provoque donc aucune invite dans aucun mode.
fn run_generate(
    contexte: &Contexte,
    mots: Option<usize>,
    longueur: Option<usize>,
    copier: bool,
) -> Result<(), CliError> {
    let valeur = match ouvrir_le_transport(contexte) {
        Some(mut session) => match mots {
            Some(n) => session.generate_passphrase(n)?,
            None => session.generate_password(
                longueur.unwrap_or(commands::generate::DEFAULT_PASSWORD_LENGTH),
            )?,
        },
        None => {
            let mut rng = OsRng;
            match mots {
                Some(n) => commands::generate::passphrase(n, &mut rng)?,
                None => commands::generate::password(
                    longueur.unwrap_or(commands::generate::DEFAULT_PASSWORD_LENGTH),
                    &mut rng,
                )?,
            }
        }
    };
    sortir_valeur_generee(&valeur, copier);
    Ok(())
}

fn run_totp(contexte: &Contexte, selecteur: &str) -> Result<(), CliError> {
    let (code, restant) = match ouvrir_le_transport(contexte) {
        Some(mut session) => {
            deverrouiller_par_l_agent(&mut session, contexte)?;
            let entrees = session.list_entries()?;
            let choisie = &entrees[resoudre_par_l_agent(&entrees, selecteur)?];
            // Le code est calculé par l'agent : la graine ne sort pas de lui
            // pour cet usage (`docs/design.md` §6.6).
            session.totp_code(&choisie.id)?.ok_or(CliError::NoTotp)?
        }
        None => {
            let vault = ouvrir_en_direct(contexte)?;
            let maintenant = time_fmt::now_unix_secs();
            commands::totp::current(&vault, selecteur, maintenant)?
        }
    };
    println!("{code} (expire dans {restant}s)");
    Ok(())
}

/// Toujours en mode direct : voir la documentation de `Commande::ExportTotp`.
///
/// Sans confirmation supplémentaire au-delà du déverrouillage du coffre
/// (`docs/totp-export-spec.md` §3) : pas de fenêtre pour un coffre sans
/// entrée TOTP, pas de rejeu de mot de passe. L'avertissement du feuillet
/// (§6) est porté par la fenêtre elle-même — voir
/// `recovery_kit::window_totp` — pas par ce texte de terminal, qui ne fait
/// que le répéter pour qui suit la sortie standard.
fn run_export_totp(contexte: &Contexte) -> Result<(), CliError> {
    let vault = ouvrir_en_direct(contexte)?;
    let entrees = commands::export_totp::collecter_entrees_totp(&vault)?;
    drop(vault);

    if entrees.is_empty() {
        println!("Aucune entrée TOTP dans ce coffre : rien à exporter.");
        return Ok(());
    }

    let nb = entrees.len();
    let mut construites = Vec::with_capacity(nb);
    for entree in entrees {
        let qr = recovery_kit::qr::encoder_texte(&entree.uri)?;
        construites.push((entree.titre, qr));
    }

    let contenu = recovery_kit::sheet::ContenuTotp::etablir(construites);
    let poignee = recovery_kit::afficher_export(contenu, None);

    println!();
    println!("=== EXPORT TOTP ===");
    println!();
    if poignee.attendre_l_apparition(std::time::Duration::from_secs(10)) {
        println!(
            "Une fenêtre SidVault affiche un feuillet portant {nb} entrée(s) TOTP, un code QR \
             par entrée."
        );
        println!(
            "Ce feuillet porte {nb} secret(s) d'authentification à deux facteurs : qui le lit \
             ou le photographie peut se faire passer pour vous sur autant de services."
        );
        println!("Imprimez-le depuis cette fenêtre, puis fermez-la.");
        println!();
        match poignee.attendre() {
            recovery_kit::KitOutcome::Affiche { imprime: true, .. } => {
                println!("Feuillet imprimé.");
            }
            recovery_kit::KitOutcome::Affiche {
                dernier_echec: Some(raison),
                ..
            } => {
                println!("Fenêtre fermée sans impression aboutie : {raison}");
            }
            recovery_kit::KitOutcome::Affiche { .. } => {
                println!("Fenêtre fermée sans avoir imprimé.");
            }
            recovery_kit::KitOutcome::Indisponible => {
                // Inatteignable en pratique : la fenêtre venait de publier
                // son HWND. Gardé pour ne jamais laisser une branche muette.
                println!("La fenêtre d'export a disparu de façon inattendue.");
            }
        }
    } else {
        println!(
            "La fenêtre d'export n'a pas pu s'ouvrir sur cette machine : aucune surface \
             graphique utilisable ici."
        );
    }
    Ok(())
}

/// Résout un sélecteur parmi les entrées renvoyées par l'agent, avec
/// **exactement** la même correspondance que le mode direct
/// (`sidvault_cli::selector::resolve_position`).
fn resoudre_par_l_agent(
    entrees: &[sidvault_proto::response::EntrySummary],
    selecteur: &str,
) -> Result<usize, CliError> {
    let candidats: Vec<(String, String)> = entrees
        .iter()
        .map(|e| (e.id.clone(), e.title.clone()))
        .collect();
    selector::resolve_position(&candidats, selecteur).map_err(CliError::from)
}

/// `sidvault import` : lit et analyse le fichier avant même de demander le
/// mot de passe maître — un fichier illisible ou dans le mauvais format
/// doit être signalé sans qu'un déverrouillage inutile ait eu lieu.
///
/// **Toujours en mode direct** (voir l'en-tête de ce fichier) : un import est
/// une écriture en lot, et le protocole n'a pas de message de lot — chaque
/// entrée y serait une requête suivie d'une réécriture complète du fichier
/// coffre par l'agent. L'aperçu, qui est le comportement par défaut, n'écrit
/// de toute façon rien du tout.
fn run_import(
    paths: &VaultPaths,
    format: ImportFormat,
    fichier: &Path,
    appliquer: bool,
    remplacer: bool,
    colonnes: Option<String>,
) -> Result<(), CliError> {
    let octets = std::fs::read(fichier)
        .map_err(|e| CliError::ImportUnreadable(format!("{} : {e}", fichier.display())))?;

    let mapping = colonnes
        .as_deref()
        .map(commands::import::parse_column_mapping)
        .transpose()?;
    let parsed = commands::import::parse(format, &octets, mapping.as_ref())?;

    let mdp = master_password::read_once("Mot de passe maître : ")?;
    let mut vault = vault_ops::open(paths, mdp.as_bytes())?;

    let plan = commands::import::plan_import(vault.list(), parsed.records);

    println!("Fichier analysé : {}", fichier.display());
    println!();
    if !parsed.dropped.is_empty() {
        println!(
            "Lignes ignorées ({}), avec leur emplacement dans le fichier source :",
            parsed.dropped.len()
        );
        for d in &parsed.dropped {
            println!("  {} : {}", d.location, d.reason);
        }
        println!();
    }

    println!("Entrées à ajouter ({}) :", plan.to_add.len());
    for r in &plan.to_add {
        println!("  {}", r.title);
    }

    if !plan.duplicates.is_empty() {
        println!();
        if remplacer {
            println!(
                "Entrées existantes qui seront remplacées ({}) :",
                plan.duplicates.len()
            );
        } else {
            println!(
                "Entrées déjà présentes (même titre, même utilisateur), ignorées ({}). \
                 Relancez avec --remplacer pour les mettre à jour à la place :",
                plan.duplicates.len()
            );
        }
        for (r, _) in &plan.duplicates {
            println!("  {}", r.title);
        }
    }

    if !appliquer {
        println!();
        println!(
            "Aperçu seul : rien n'a été modifié dans le coffre. Relancez avec --appliquer pour \
             importer réellement."
        );
        return Ok(());
    }

    let mut rng = OsRng;
    let maintenant = time_fmt::now_unix_ms();
    let resume = commands::import::apply_import(&mut vault, plan, remplacer, maintenant, &mut rng)?;
    vault_ops::save(paths, &mut vault, &mut rng)?;

    println!();
    println!(
        "Import terminé : {} ajoutée(s), {} remplacée(s), {} ignorée(s) en doublon.",
        resume.added, resume.replaced, resume.skipped_duplicates
    );
    println!(
        "Si un agent SidVault tourne, il détient encore la version d'avant cet import : \
         redémarrez-le pour qu'il relise le fichier."
    );
    println!();
    println!(
        "ATTENTION : {} contient des mots de passe en clair. Supprimez ce fichier maintenant — \
         il se trouve peut-être aussi encore dans votre dossier de téléchargements, et \
         potentiellement synchronisé dans un service cloud (OneDrive, Google Drive, iCloud...). \
         SidVault ne le supprime pas lui-même : c'est à vous de le faire.",
        fichier.display()
    );
    Ok(())
}
