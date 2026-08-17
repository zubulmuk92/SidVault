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
//! **`init` et `import` restent toujours en mode direct**, et ce n'est pas un
//! oubli. `init` n'a aucun message à envoyer : l'agent n'implémente pas
//! `CreateVault` dans cette ossature (`crates/sidvault-agent/src/lib.rs`), et
//! la création de coffre est explicitement laissée au CLI. `import` écrit un
//! lot d'entrées d'un coup ; le faire passer par le pipe le découperait en une
//! requête et une réécriture complète du fichier **par entrée**, là où une
//! écriture directe unique est plus simple et plus sûre — et l'aperçu, qui est
//! le mode par défaut, n'a de toute façon rien à écrire.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use zeroize::Zeroizing;

use sidvault_cli::agent::session::AgentSession;
use sidvault_cli::commands::import::ImportFormat;
use sidvault_cli::commands::list::EntrySummary;
use sidvault_cli::commands::show::ShownEntry;
use sidvault_cli::entry_input::EntryFields;
use sidvault_cli::errors::CliError;
use sidvault_cli::paths::VaultPaths;
use sidvault_cli::{
    agent, argon2_calib, atomic_write, clipboard, commands, master_password, selector, terminal,
    time_fmt, vault_ops,
};
use sidvault_core::encode_recovery_key;
use sidvault_core::rng::OsRng;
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

    #[command(subcommand)]
    commande: Commande,
}

#[derive(Subcommand)]
enum Commande {
    /// Crée un nouveau coffre. Toujours en mode direct (voir l'en-tête).
    Init,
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

    let paths = VaultPaths::resolve(coffre, fichier_cle)?;
    atomic_write::sweep_orphan_temps(paths.vault());

    let contexte = Contexte {
        paths,
        instance_tag: instance_tag.unwrap_or_default(),
        #[cfg(feature = "devtest")]
        mot_de_passe_de_test,
    };

    match commande {
        Commande::Init => run_init(&contexte.paths),
        Commande::List => run_list(&contexte),
        Commande::Show {
            selecteur,
            afficher,
        } => run_show(&contexte, &selecteur, afficher),
        Commande::Add { generer, longueur } => run_add(&contexte, generer, longueur),
        Commande::Edit { selecteur } => run_edit(&contexte, &selecteur),
        Commande::Remove { selecteur, oui } => run_remove(&contexte, &selecteur, oui),
        Commande::Generate {
            mots,
            longueur,
            copier,
        } => run_generate(&contexte, mots, longueur, copier),
        Commande::Totp { selecteur } => run_totp(&contexte, &selecteur),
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
    #[cfg(feature = "devtest")]
    if let Some(valeur) = &contexte.mot_de_passe_de_test {
        return Ok(Zeroizing::new(valeur.clone()));
    }
    let _ = contexte;
    master_password::read_once("Mot de passe maître : ")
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
fn run_init(paths: &VaultPaths) -> Result<(), CliError> {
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

    let mdp = master_password::read_with_confirmation(
        "Nouveau mot de passe maître : ",
        "Confirmez le mot de passe maître : ",
    )?;

    let mut rng = OsRng;
    let maintenant = time_fmt::now_unix_ms();
    let prepared = commands::init::prepare(mdp.as_bytes(), argon2, maintenant, &mut rng)?;

    println!();
    println!("=== KIT DE RÉCUPÉRATION — À TRANSCRIRE MAINTENANT SUR UN SUPPORT PAPIER ===");
    println!();
    println!("{}", *encode_recovery_key(&prepared.recovery_key));
    println!();
    println!("ATTENTION :");
    println!("  - Cette clé ne sera plus jamais réaffichée par SidVault : c'est le seul");
    println!("    moyen de récupérer ce coffre si vous perdez le mot de passe maître ET");
    println!("    le fichier-clé.");
    println!("  - Transcrivez-la immédiatement sur un support physique, rangé hors ligne.");
    println!("  - L'historique (scrollback) de ce terminal contient maintenant cette clé");
    println!("    en clair. Fermez cette fenêtre une fois la transcription terminée.");
    println!();

    let confirmation = terminal::read_line(&format!(
        "Tapez « {} » pour confirmer la création du coffre : ",
        commands::init::CONFIRMATION_TOKEN
    ))?;
    if !commands::init::confirmation_matches(&confirmation) {
        return Err(CliError::CreationNotConfirmed);
    }

    commands::init::commit(paths, prepared, &mut rng)?;
    println!();
    println!("Coffre créé : {}", paths.vault().display());
    println!("Fichier-clé écrit : {}", paths.keyfile().display());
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
            confirmer_suppression(&choisie.title, oui)?;
            session.delete_entry(&choisie.id)?;
            choisie.title.clone()
        }
        None => {
            let mut vault = ouvrir_en_direct(contexte)?;
            let cible = selector::resolve(vault.list(), selecteur)?.clone();
            confirmer_suppression(&cible.title, oui)?;
            commands::remove::remove(&mut vault, selecteur)?;
            let mut rng = OsRng;
            vault_ops::save(&contexte.paths, &mut vault, &mut rng)?;
            cible.title.clone()
        }
    };
    println!("Entrée supprimée : {titre_supprime}");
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
