//! `sidvault-devtest` — client de test, **jamais un binaire livré**.
//!
//! Analogue au `sidvault-testclient` que `docs/j2a-spec.md` §9.1 définit
//! pour l'agent complet, et pour exactement la même raison : `sidvault`
//! verrouille son mot de passe maître derrière un vrai terminal
//! (`sidvault_cli::master_password`), qu'aucun harnais d'automatisation ne
//! peut simuler — y compris celui qui a servi à vérifier ce jalon, dont les
//! processus lancés n'ont ni `CONIN$` ni entrée standard réellement
//! interactive. Ce binaire prend donc le mot de passe maître et les champs
//! d'une entrée en arguments de ligne de commande, **ce qui serait interdit
//! sans exception sur `sidvault`** (voir sa documentation), et ne l'est
//! ici que parce que ce binaire :
//!
//! - n'est **jamais** compilé par défaut (`cargo build` seul ne le produit
//!   pas : voir `required-features = ["devtest"]` dans `Cargo.toml`) ;
//! - n'est **jamais** installé ni distribué — il n'existe que dans l'arbre
//!   de compilation, comme `sidvault-testclient` ;
//! - ne fait la démonstration d'aucune capacité que `sidvault` n'a pas déjà
//!   par ailleurs : il appelle exactement les mêmes fonctions de
//!   `sidvault_cli`, seule la provenance du mot de passe change.
//!
//! Sert à produire, dans le rapport de ce jalon, une transcription d'usage
//! réel du CLI (processus séparés, vrais fichiers sur disque, coffre rouvert
//! dans une invocation neuve) sans quoi « le CLI compile » ne serait pas une
//! preuve qu'il fonctionne.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};

use sidvault_cli::commands::import::ImportFormat;
use sidvault_cli::entry_input::EntryFields;
use sidvault_cli::errors::CliError;
use sidvault_cli::paths::VaultPaths;
use sidvault_cli::{argon2_calib, atomic_write, commands, selector, time_fmt, vault_ops};
use sidvault_core::encode_recovery_key;
use sidvault_core::rng::OsRng;

/// Voir `FormatImportArg` dans `sidvault.rs` : même raison de dupliquer ce
/// petit miroir plutôt que de faire dépendre `sidvault_cli` de `clap`.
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

#[derive(Parser)]
#[command(
    name = "sidvault-devtest",
    about = "Client de test — jamais un binaire livré."
)]
struct Cli {
    #[arg(long = "coffre", global = true)]
    coffre: Option<PathBuf>,
    #[arg(long = "fichier-cle", global = true)]
    fichier_cle: Option<PathBuf>,
    /// Mot de passe maître — jamais autorisé sur `sidvault` lui-même.
    #[arg(long = "mot-de-passe", global = true)]
    mot_de_passe: Option<String>,
    #[command(subcommand)]
    commande: Commande,
}

#[derive(Subcommand)]
enum Commande {
    Init {
        #[arg(long)]
        confirmer: bool,
    },
    /// Change le mot de passe maître. `--nouveau-mot-de-passe` en argument,
    /// pour la même raison que `--mot-de-passe` : voir l'en-tête de ce fichier.
    #[command(name = "change-mot-de-passe")]
    ChangeMotDePasse {
        #[arg(long = "nouveau-mot-de-passe")]
        nouveau_mot_de_passe: String,
    },
    /// Renouvelle la clé de récupération et **imprime la nouvelle clé en
    /// clair**, ce que `sidvault` ne fait jamais : lui la montre dans une
    /// fenêtre native. C'est ce qui permet de vérifier, depuis un script, que
    /// la nouvelle clé ouvre réellement le coffre et que l'ancienne ne l'ouvre
    /// plus — y compris avec un lecteur indépendant.
    #[command(name = "renouveler-cle-de-recuperation")]
    RenouvelerCleDeRecuperation {
        /// Sans ce drapeau, la clé est calculée et affichée mais rien n'est
        /// écrit : c'est l'équivalent d'une confirmation refusée dans
        /// `sidvault`.
        #[arg(long)]
        confirmer: bool,
    },
    List,
    Show {
        selecteur: String,
        #[arg(long)]
        afficher: bool,
    },
    Add {
        #[arg(long, default_value = "")]
        title: String,
        #[arg(long, default_value = "")]
        username: String,
        #[arg(long, default_value = "")]
        url: String,
        #[arg(long, default_value = "")]
        password: String,
        #[arg(long, default_value = "")]
        note: String,
        #[arg(long = "totp-secret", default_value = "")]
        totp_secret: String,
    },
    Edit {
        selecteur: String,
        #[arg(long, default_value = "")]
        title: String,
        #[arg(long, default_value = "")]
        username: String,
        #[arg(long, default_value = "")]
        url: String,
        #[arg(long, default_value = "")]
        password: String,
        #[arg(long, default_value = "")]
        note: String,
        #[arg(long = "totp-secret", default_value = "")]
        totp_secret: String,
    },
    Remove {
        selecteur: String,
    },
    Generate {
        #[arg(long = "mots", conflicts_with = "longueur")]
        mots: Option<usize>,
        #[arg(long = "longueur", conflicts_with = "mots")]
        longueur: Option<usize>,
    },
    Totp {
        selecteur: String,
    },
    Import {
        #[arg(long = "format", value_enum)]
        format: FormatImportArg,
        fichier: PathBuf,
        #[arg(long = "appliquer")]
        appliquer: bool,
        #[arg(long = "remplacer")]
        remplacer: bool,
        #[arg(long = "colonnes")]
        colonnes: Option<String>,
    },
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Erreur : {e}");
            ExitCode::from(e.exit_code())
        }
    }
}

fn run(cli: Cli) -> Result<(), CliError> {
    let paths = VaultPaths::resolve(cli.coffre, cli.fichier_cle)?;
    atomic_write::sweep_orphan_temps(paths.vault());
    let mut rng = OsRng;

    match cli.commande {
        Commande::Init { confirmer } => {
            if paths.vault().exists() {
                return Err(CliError::VaultAlreadyExists(paths.vault().to_path_buf()));
            }
            let mdp = cli.mot_de_passe.ok_or(CliError::MissingTestPassword)?;
            let argon2 = argon2_calib::calibrate_for_this_machine();
            println!(
                "Argon2id calibré : {} Mio, {} passe(s), parallélisme {}.",
                argon2.m_kib / 1024,
                argon2.t,
                argon2.p
            );
            let maintenant = time_fmt::now_unix_ms();
            let prepared = commands::init::prepare(mdp.as_bytes(), argon2, maintenant, &mut rng)?;
            println!(
                "Clé de récupération (test) : {}",
                *encode_recovery_key(&prepared.recovery_key)
            );
            if !confirmer {
                return Err(CliError::CreationNotConfirmed);
            }
            commands::init::commit(&paths, prepared, &mut rng)?;
            println!("Coffre créé : {}", paths.vault().display());
            Ok(())
        }
        Commande::ChangeMotDePasse {
            nouveau_mot_de_passe,
        } => {
            let actuel = cli.mot_de_passe.ok_or(CliError::MissingTestPassword)?;
            let argon2 = argon2_calib::calibrate_for_this_machine();
            println!(
                "Argon2id recalibré : {} Mio, {} passe(s), parallélisme {}.",
                argon2.m_kib / 1024,
                argon2.t,
                argon2.p
            );
            let issue = commands::rotation::changer_mot_de_passe(
                &paths,
                actuel.as_bytes(),
                nouveau_mot_de_passe.as_bytes(),
                argon2,
                &mut rng,
            )?;
            println!(
                "Mot de passe maître changé. Paramètres avant : {:?}, après : {:?}.",
                issue.argon2_avant, issue.argon2_apres
            );
            println!(
                "Sauvegarde de l'ancien coffre : {}.",
                if issue.rapport.backup_ok {
                    "écrite"
                } else {
                    "ÉCHOUÉE"
                }
            );
            Ok(())
        }
        Commande::RenouvelerCleDeRecuperation { confirmer } => {
            let actuel = cli.mot_de_passe.ok_or(CliError::MissingTestPassword)?;
            let prepare =
                commands::rotation::preparer_renouvellement(&paths, actuel.as_bytes(), &mut rng)?;
            println!(
                "Nouvelle clé de récupération (test) : {}",
                *encode_recovery_key(prepare.recovery_key())
            );
            if !confirmer {
                // Équivalent d'une confirmation refusée : le préparé est
                // détruit sans qu'un octet n'ait été écrit.
                return Err(CliError::RenewalNotConfirmed);
            }
            let rapport = commands::rotation::valider_renouvellement(&paths, prepare, &mut rng)?;
            println!(
                "Clé de récupération remplacée. Sauvegarde de l'ancien coffre : {}.",
                if rapport.backup_ok {
                    "écrite"
                } else {
                    "ÉCHOUÉE"
                }
            );
            Ok(())
        }
        Commande::List => {
            let vault = ouvrir(&paths, &cli.mot_de_passe)?;
            for e in commands::list::summarize(&vault) {
                println!(
                    "{}  {}  {}  {}",
                    &e.id[..8],
                    e.title,
                    e.username.as_deref().unwrap_or("-"),
                    e.folder.as_deref().unwrap_or("-")
                );
            }
            Ok(())
        }
        Commande::Show {
            selecteur,
            afficher,
        } => {
            let vault = ouvrir(&paths, &cli.mot_de_passe)?;
            let maintenant = time_fmt::now_unix_secs();
            let entree = commands::show::show(&vault, &selecteur, maintenant)?;
            println!("Titre : {}", entree.title);
            if let Some(u) = &entree.username {
                println!("Utilisateur : {u}");
            }
            if let Some(totp) = &entree.totp {
                println!(
                    "Code TOTP : {} ({}s restantes)",
                    totp.code, totp.seconds_remaining
                );
            }
            match (&entree.password, afficher) {
                (Some(m), true) => println!("Mot de passe : {m}"),
                (Some(_), false) => match sidvault_cli::clipboard::copy_excluded(
                    entree.password.as_deref().unwrap_or_default(),
                ) {
                    Ok(sequence) => println!("Copié dans le presse-papiers (séquence {sequence})."),
                    Err(e) => println!("Copie impossible ({e})."),
                },
                (None, _) => {}
            }
            Ok(())
        }
        Commande::Add {
            title,
            username,
            url,
            password,
            note,
            totp_secret,
        } => {
            let mut vault = ouvrir(&paths, &cli.mot_de_passe)?;
            let maintenant = time_fmt::now_unix_ms();
            let champs = EntryFields {
                title,
                username,
                url,
                password,
                note,
                totp_secret,
            };
            let id = commands::add::add(&mut vault, champs, maintenant, &mut rng)?;
            vault_ops::save(&paths, &mut vault, &mut rng)?;
            println!("Entrée ajoutée : {}", selector::id_hex(&id));
            Ok(())
        }
        Commande::Edit {
            selecteur,
            title,
            username,
            url,
            password,
            note,
            totp_secret,
        } => {
            let mut vault = ouvrir(&paths, &cli.mot_de_passe)?;
            let maintenant = time_fmt::now_unix_ms();
            let champs = EntryFields {
                title,
                username,
                url,
                password,
                note,
                totp_secret,
            };
            let id = commands::edit::edit(&mut vault, &selecteur, champs, maintenant, &mut rng)?;
            vault_ops::save(&paths, &mut vault, &mut rng)?;
            println!("Entrée modifiée : {}", selector::id_hex(&id));
            Ok(())
        }
        Commande::Remove { selecteur } => {
            let mut vault = ouvrir(&paths, &cli.mot_de_passe)?;
            commands::remove::remove(&mut vault, &selecteur)?;
            vault_ops::save(&paths, &mut vault, &mut rng)?;
            println!("Entrée supprimée.");
            Ok(())
        }
        Commande::Generate { mots, longueur } => {
            let valeur = if let Some(n) = mots {
                commands::generate::passphrase(n, &mut rng)?
            } else {
                commands::generate::password(
                    longueur.unwrap_or(commands::generate::DEFAULT_PASSWORD_LENGTH),
                    &mut rng,
                )?
            };
            println!("{}", *valeur);
            Ok(())
        }
        Commande::Totp { selecteur } => {
            let vault = ouvrir(&paths, &cli.mot_de_passe)?;
            let maintenant = time_fmt::now_unix_secs();
            let (code, restant) = commands::totp::current(&vault, &selecteur, maintenant)?;
            println!("{code} (expire dans {restant}s)");
            Ok(())
        }
        Commande::Import {
            format,
            fichier,
            appliquer,
            remplacer,
            colonnes,
        } => {
            let octets = std::fs::read(&fichier)
                .map_err(|e| CliError::ImportUnreadable(format!("{} : {e}", fichier.display())))?;
            let mapping = colonnes
                .as_deref()
                .map(commands::import::parse_column_mapping)
                .transpose()?;
            let parsed = commands::import::parse(format.into(), &octets, mapping.as_ref())?;

            let mut vault = ouvrir(&paths, &cli.mot_de_passe)?;
            let plan = commands::import::plan_import(vault.list(), parsed.records);

            println!(
                "Analyse : {} à ajouter, {} doublon(s), {} ligne(s) ignorée(s).",
                plan.to_add.len(),
                plan.duplicates.len(),
                parsed.dropped.len()
            );
            for d in &parsed.dropped {
                println!("  ignorée — {} : {}", d.location, d.reason);
            }

            if !appliquer {
                println!("Aperçu seul (--appliquer absent).");
                return Ok(());
            }

            let maintenant = time_fmt::now_unix_ms();
            let resume =
                commands::import::apply_import(&mut vault, plan, remplacer, maintenant, &mut rng)?;
            vault_ops::save(&paths, &mut vault, &mut rng)?;
            println!(
                "Import terminé : {} ajoutée(s), {} remplacée(s), {} ignorée(s).",
                resume.added, resume.replaced, resume.skipped_duplicates
            );
            Ok(())
        }
    }
}

fn ouvrir(
    paths: &VaultPaths,
    mot_de_passe: &Option<String>,
) -> Result<sidvault_core::UnlockedVault, CliError> {
    let mdp = mot_de_passe
        .as_ref()
        .ok_or(CliError::MissingTestPassword)?
        .clone();
    vault_ops::open(paths, mdp.as_bytes())
}
