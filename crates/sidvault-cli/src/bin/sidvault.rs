//! `sidvault` — client en ligne de commande direct de SidVault.
//!
//! Toute la logique vit dans la bibliothèque `sidvault_cli` ; ce binaire ne
//! fait que l'analyse des arguments, les invites terminal et l'affichage.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use zeroize::Zeroizing;

use sidvault_cli::commands::import::ImportFormat;
use sidvault_cli::entry_input::EntryFields;
use sidvault_cli::errors::CliError;
use sidvault_cli::paths::VaultPaths;
use sidvault_cli::{
    argon2_calib, atomic_write, clipboard, commands, master_password, selector, terminal, time_fmt,
    vault_ops,
};
use sidvault_core::encode_recovery_key;
use sidvault_core::rng::OsRng;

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

/// Gestionnaire de mots de passe SidVault — client direct (jalon J2a).
#[derive(Parser)]
#[command(
    name = "sidvault",
    version,
    about = "Gestionnaire de mots de passe SidVault (mode direct)."
)]
struct Cli {
    /// Chemin du fichier coffre (défaut : %LOCALAPPDATA%\SidVault\vault.svault).
    #[arg(long = "coffre", global = true)]
    coffre: Option<PathBuf>,

    /// Chemin du fichier-clé (défaut : à côté du coffre).
    #[arg(long = "fichier-cle", global = true)]
    fichier_cle: Option<PathBuf>,

    #[command(subcommand)]
    commande: Commande,
}

#[derive(Subcommand)]
enum Commande {
    /// Crée un nouveau coffre.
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
    /// --appliquer n'est pas passé.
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
    let Cli {
        coffre,
        fichier_cle,
        commande,
    } = cli;

    // Traitée avant toute résolution de chemin de coffre : cette commande
    // interne n'a besoin ni du coffre ni du fichier-clé.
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

    match commande {
        Commande::Init => run_init(&paths),
        Commande::List => run_list(&paths),
        Commande::Show {
            selecteur,
            afficher,
        } => run_show(&paths, &selecteur, afficher),
        Commande::Add { generer, longueur } => run_add(&paths, generer, longueur),
        Commande::Edit { selecteur } => run_edit(&paths, &selecteur),
        Commande::Remove { selecteur, oui } => run_remove(&paths, &selecteur, oui),
        Commande::Generate {
            mots,
            longueur,
            copier,
        } => run_generate(mots, longueur, copier),
        Commande::Totp { selecteur } => run_totp(&paths, &selecteur),
        Commande::Import {
            format,
            fichier,
            appliquer,
            remplacer,
            colonnes,
        } => run_import(
            &paths,
            format.into(),
            &fichier,
            appliquer,
            remplacer,
            colonnes,
        ),
        Commande::ClipboardClear { .. } => unreachable!("traité plus haut"),
    }
}

fn unlock_password_prompt() -> Result<Zeroizing<String>, CliError> {
    master_password::read_once("Mot de passe maître : ")
}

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
    Ok(())
}

fn run_list(paths: &VaultPaths) -> Result<(), CliError> {
    let mdp = unlock_password_prompt()?;
    let vault = vault_ops::open(paths, mdp.as_bytes())?;
    let resume = commands::list::summarize(&vault);

    if resume.is_empty() {
        println!("Ce coffre ne contient encore aucune entrée.");
        return Ok(());
    }
    for e in &resume {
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
    Ok(())
}

fn run_show(paths: &VaultPaths, selecteur: &str, afficher: bool) -> Result<(), CliError> {
    let mdp = unlock_password_prompt()?;
    let vault = vault_ops::open(paths, mdp.as_bytes())?;
    let maintenant = time_fmt::now_unix_secs();
    let entree = commands::show::show(&vault, selecteur, maintenant)?;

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
    Ok(())
}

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

fn run_add(paths: &VaultPaths, generer: bool, longueur: Option<usize>) -> Result<(), CliError> {
    let mdp = unlock_password_prompt()?;
    let mut vault = vault_ops::open(paths, mdp.as_bytes())?;

    let title = terminal::read_line("Titre : ")?;
    let username = terminal::read_line("Nom d'utilisateur (facultatif) : ")?;
    let url = terminal::read_line("URL (facultative) : ")?;

    let password = if generer {
        let mut rng = OsRng;
        let longueur = longueur.unwrap_or(commands::generate::DEFAULT_PASSWORD_LENGTH);
        let genere = commands::generate::password(longueur, &mut rng)?;
        println!("Mot de passe généré : {}", *genere);
        (*genere).clone()
    } else {
        read_masked_with_confirmation("Mot de passe : ", "Confirmez le mot de passe : ")?
    };

    let note = terminal::read_line("Note (facultative) : ")?;
    let totp_secret = terminal::read_line("Secret TOTP, Base32 ou URI otpauth:// (facultatif) : ")?;

    let champs = EntryFields {
        title,
        username,
        url,
        password,
        note,
        totp_secret,
    };

    let mut rng = OsRng;
    let maintenant = time_fmt::now_unix_ms();
    let id = commands::add::add(&mut vault, champs, maintenant, &mut rng)?;
    vault_ops::save(paths, &mut vault, &mut rng)?;
    println!("Entrée ajoutée : {}", selector::id_hex(&id));
    Ok(())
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

fn run_edit(paths: &VaultPaths, selecteur: &str) -> Result<(), CliError> {
    let mdp = unlock_password_prompt()?;
    let mut vault = vault_ops::open(paths, mdp.as_bytes())?;

    let existante = selector::resolve(vault.list(), selecteur)?.clone();
    let secret_existant = vault.reveal(&existante.id)?;

    println!(
        "Modification de « {} ». Laissez vide pour conserver la valeur actuelle.",
        existante.title
    );
    let title = read_or_keep("Titre", &existante.title)?;
    let username = read_or_keep(
        "Nom d'utilisateur",
        existante.username.as_deref().unwrap_or(""),
    )?;
    let url = read_or_keep(
        "URL",
        existante.urls.first().map(String::as_str).unwrap_or(""),
    )?;

    let changer_mdp = terminal::read_yes_no("Changer le mot de passe ?", false)?;
    let password = if changer_mdp {
        read_masked_with_confirmation(
            "Nouveau mot de passe : ",
            "Confirmez le nouveau mot de passe : ",
        )?
    } else {
        secret_existant.password.clone().unwrap_or_default()
    };

    let note = read_or_keep("Note", secret_existant.note.as_deref().unwrap_or(""))?;

    let totp_deja_present = secret_existant.totp.is_some();
    let invite_totp = if totp_deja_present {
        "Secret TOTP, Base32 ou URI otpauth:// [existant, laissez vide pour le conserver] : "
    } else {
        "Secret TOTP, Base32 ou URI otpauth:// (facultatif) : "
    };
    let totp_secret_saisi = terminal::read_line(invite_totp)?;

    let champs = EntryFields {
        title,
        username,
        url,
        password,
        note,
        totp_secret: totp_secret_saisi.clone(),
    };

    let mut rng = OsRng;
    let maintenant = time_fmt::now_unix_ms();
    let id = commands::edit::edit(&mut vault, selecteur, champs, maintenant, &mut rng)?;

    // `commands::edit::edit` ne connaît que la saisie brute : une saisie
    // vide y efface le générateur TOTP. Ici, dans la couche interactive, une
    // saisie vide signifie au contraire « conserver l'existant » — c'est
    // cette politique d'édition, propre à l'invite, qui restaure le
    // générateur d'origine après coup si l'utilisateur n'a rien tapé.
    if totp_secret_saisi.trim().is_empty() && totp_deja_present {
        if let Some(meta) = vault.list().iter().find(|m| m.id == id).cloned() {
            let mut secret_a_jour = vault.reveal(&id)?;
            secret_a_jour.totp = secret_existant.totp.clone();
            vault.upsert(meta, &secret_a_jour, maintenant, &mut rng)?;
        }
    }

    vault_ops::save(paths, &mut vault, &mut rng)?;
    println!("Entrée modifiée : {}", selector::id_hex(&id));
    Ok(())
}

fn run_remove(paths: &VaultPaths, selecteur: &str, oui: bool) -> Result<(), CliError> {
    let mdp = unlock_password_prompt()?;
    let mut vault = vault_ops::open(paths, mdp.as_bytes())?;
    let cible = selector::resolve(vault.list(), selecteur)?.clone();

    let confirme = oui
        || terminal::read_yes_no(
            &format!(
                "Supprimer « {} » ? Cette action est irréversible.",
                cible.title
            ),
            false,
        )?;
    if !confirme {
        return Err(CliError::RemovalNotConfirmed);
    }

    commands::remove::remove(&mut vault, selecteur)?;
    let mut rng = OsRng;
    vault_ops::save(paths, &mut vault, &mut rng)?;
    println!("Entrée supprimée : {}", cible.title);
    Ok(())
}

fn run_generate(
    mots: Option<usize>,
    longueur: Option<usize>,
    copier: bool,
) -> Result<(), CliError> {
    let mut rng = OsRng;
    let valeur = if let Some(n) = mots {
        commands::generate::passphrase(n, &mut rng)?
    } else {
        let longueur = longueur.unwrap_or(commands::generate::DEFAULT_PASSWORD_LENGTH);
        commands::generate::password(longueur, &mut rng)?
    };

    if copier {
        match clipboard::copy_excluded(&valeur) {
            // Même ordre que pour `show` : programmer, puis annoncer ce qui
            // est effectivement vrai.
            Ok(_) => match clipboard::schedule_clear(&valeur) {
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
                println!("{}", *valeur);
            }
        }
    } else {
        println!("{}", *valeur);
    }
    Ok(())
}

fn run_totp(paths: &VaultPaths, selecteur: &str) -> Result<(), CliError> {
    let mdp = unlock_password_prompt()?;
    let vault = vault_ops::open(paths, mdp.as_bytes())?;
    let maintenant = time_fmt::now_unix_secs();
    let (code, restant) = commands::totp::current(&vault, selecteur, maintenant)?;
    println!("{code} (expire dans {restant}s)");
    Ok(())
}

/// `sidvault import` : lit et analyse le fichier avant même de demander le
/// mot de passe maître — un fichier illisible ou dans le mauvais format
/// doit être signalé sans qu'un déverrouillage inutile ait eu lieu.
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

    let mdp = unlock_password_prompt()?;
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
