//! Erreurs du CLI : toujours en français, jamais un secret ni le détail
//! interne d'un format de fichier (`docs/design.md` §8).

use std::fmt;

use crate::selector::SelectorError;

/// Erreur observable par l'utilisateur du CLI.
///
/// Chaque variante porte déjà son message final : `main` n'a qu'à
/// l'afficher, jamais à reconstruire une phrase à partir d'un code interne.
#[derive(Debug)]
pub enum CliError {
    /// L'entrée standard n'est pas un terminal : aucune saisie masquée n'est
    /// possible, et aucun repli (variable d'environnement, fichier, tube)
    /// n'est ouvert à sa place (spec §6.1).
    StdinNotATerminal,
    /// Les deux saisies du mot de passe maître à la création ne
    /// correspondent pas.
    PasswordConfirmationMismatch,
    /// La confirmation explicite de création n'a pas été tapée correctement.
    CreationNotConfirmed,
    /// La confirmation explicite du renouvellement de la clé de récupération
    /// n'a pas été tapée correctement. Rien n'a été écrit : l'ancienne clé
    /// reste la bonne.
    RenewalNotConfirmed,
    /// Le keyslot réécrit n'a pas rouvert le coffre candidat lors du contrôle
    /// qui précède l'écriture. **Rien n'est écrit** dans ce cas : le coffre sur
    /// disque est intact et l'ancien facteur continue de l'ouvrir.
    RewrapVerificationFailed,
    /// Le coffre n'existe pas au chemin attendu.
    VaultNotFound(std::path::PathBuf),
    /// Un coffre existe déjà à ce chemin : `init` ne l'écrase jamais.
    VaultAlreadyExists(std::path::PathBuf),
    /// Le fichier-clé n'a pas pu être lu.
    KeyfileUnreadable(std::path::PathBuf),
    /// Mot de passe maître ou fichier-clé incorrects.
    BadCredentials,
    /// Ce coffre ne porte aucun keyslot mot de passe + fichier-clé.
    NoPasswordKeyslot,
    /// Le coffre est corrompu ou incohérent.
    VaultCorrupted,
    /// Le fichier coffre est illisible ou d'un format non reconnu.
    VaultUnreadable(String),
    /// Erreur venant du noyau cryptographique, déjà en français et déjà
    /// sans secret (voir `sidvault_core::Error`).
    Core(sidvault_core::Error),
    /// Aucune entrée ne correspond au sélecteur.
    SelectorNotFound(String),
    /// Plusieurs entrées correspondent au sélecteur.
    SelectorAmbiguous(String, Vec<(String, String)>),
    /// Cette entrée n'a pas de générateur TOTP configuré.
    NoTotp,
    /// Le secret TOTP fourni est illisible.
    InvalidTotpSecret,
    /// Le titre saisi est vide.
    EmptyTitle,
    /// Erreur d'entrée-sortie sur le disque.
    Io(String),
    /// Paramètres de génération invalides (longueur ou nombre de mots).
    InvalidGeneratorParams,
    /// Le presse-papiers n'a pas pu être écrit.
    ClipboardUnavailable(String),
    /// Suppression annulée : confirmation refusée.
    RemovalNotConfirmed,
    /// La fenêtre native de portefeuille (`--fenetre`) a été fermée sans
    /// aboutir — Annuler, Alt+F4, Échap. Pas une erreur de saisie : le
    /// même traitement que refuser une confirmation ailleurs dans ce CLI.
    FenetrePortefeuilleAnnulee,
    /// `sidvault-devtest` uniquement : `--mot-de-passe` non fourni.
    MissingTestPassword,
    /// Le kit de récupération n'a pas pu être établi : l'encodeur de code QR a
    /// refusé la charge. Aucun coffre n'est écrit dans ce cas — un coffre créé
    /// sans kit serait un coffre dont la clé de récupération n'a jamais été
    /// montrée à personne.
    RecoveryKitUnbuildable,
    /// Le fichier d'import ne correspond pas au format annoncé (JSON
    /// invalide, en-tête CSV attendu absent).
    ImportUnreadable(String),
    /// Le mapping `--colonnes` du CSV générique est invalide, ou une colonne
    /// qu'il désigne est absente du fichier.
    InvalidColumnMapping(String),
    /// Mode agent : la liaison avec l'agent a échoué **après** la poignée de
    /// main. Distinct du repli en mode direct, qui n'est pas une erreur : ici
    /// la commande était déjà en cours et ne peut pas reprendre depuis le
    /// début sans risquer de rejouer une écriture.
    AgentTransport(String),
    /// Mode agent : l'agent a répondu autre chose que ce que cette requête
    /// attend. Porte le nom de la requête, jamais le contenu de la réponse.
    AgentUnexpectedResponse(&'static str),
    /// Mode agent : l'agent ne voit aucun coffre là où il le cherche.
    AgentNoVault,
    /// Mode agent : l'agent détient un coffre verrouillé alors que la commande
    /// exigeait qu'il soit ouvert.
    AgentVaultLocked,
    /// Mode agent : la classe de confiance de ce binaire ne l'autorise pas à
    /// envoyer ce message.
    AgentClientNotAllowed,
    /// Mode agent : échec métier renvoyé par l'agent, déjà formulé en français
    /// et déjà sans secret par le protocole (`sidvault_proto::ErrorKind`).
    AgentBusiness(String),
    /// Le nom de sauvegarde donné à `restaurer-sauvegarde` ne correspond à
    /// aucun fichier de `backups/`, ou ne suit pas le motif de nommage exact
    /// d'une sauvegarde — y compris toute forme qui tenterait de sortir de ce
    /// répertoire.
    BackupNotFound(String),
    /// Le nom donné à `appliquer-conflit` ou `ecarter-conflit` ne désigne
    /// aucun fichier de conflit de ce coffre, ou ne suit pas le motif exact.
    ConflitIntrouvable(String),
    /// Le rang demandé à `reveal-wallet-seed --ancienne` ne désigne aucune
    /// ancienne phrase de ce portefeuille.
    AncienneGraineIntrouvable,
    /// L'argument de « declarer-extension » n'est pas un identifiant
    /// d'extension Chromium.
    IdentifiantExtensionInvalide,
    /// « declarer-extension » a été lancée sans élévation. Le manifeste vit
    /// sous %ProgramFiles%, inscriptible aux seuls administrateurs — c'est la
    /// propriété de sécurité, pas un obstacle à contourner.
    ElevationRequise,
    /// Le manifeste d'hôte natif n'a pas pu être lu, compris, ou réécrit.
    /// `cause` est une constante du programme, jamais une donnée lue.
    ManifesteHoteNatif {
        chemin: std::path::PathBuf,
        cause: &'static str,
    },
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StdinNotATerminal => write!(
                f,
                "l'entrée standard n'est pas un terminal : le mot de passe maître ne peut être \
                 saisi que dans un vrai terminal, jamais par un argument, une variable \
                 d'environnement, un fichier ou un tube. Lancez cette commande depuis un \
                 terminal interactif."
            ),
            Self::PasswordConfirmationMismatch => write!(
                f,
                "les deux saisies du mot de passe maître ne correspondent pas. Recommencez."
            ),
            Self::CreationNotConfirmed => write!(
                f,
                "création annulée : la confirmation attendue n'a pas été saisie. Aucun fichier \
                 n'a été écrit."
            ),
            Self::RenewalNotConfirmed => write!(
                f,
                "renouvellement annulé : la confirmation attendue n'a pas été saisie. Rien n'a été \
                 écrit, et votre clé de récupération actuelle reste la bonne."
            ),
            Self::RewrapVerificationFailed => write!(
                f,
                "le keyslot réécrit n'a pas rouvert le coffre lors du contrôle qui précède \
                 l'écriture : rien n'a été écrit, votre coffre est intact et vos facteurs actuels \
                 continuent de l'ouvrir. Réessayez ; si l'erreur persiste, signalez-la — c'est un \
                 défaut du programme, pas une erreur de saisie."
            ),
            Self::VaultNotFound(chemin) => write!(
                f,
                "aucun coffre trouvé à {}. Utilisez « sidvault init » pour en créer un.",
                chemin.display()
            ),
            Self::VaultAlreadyExists(chemin) => write!(
                f,
                "un coffre existe déjà à {} : « init » ne l'écrase pas. Supprimez-le ou \
                 utilisez --coffre pour en créer un autre.",
                chemin.display()
            ),
            Self::KeyfileUnreadable(chemin) => write!(
                f,
                "le fichier-clé à {} est introuvable ou illisible. Vérifiez le chemin, ou \
                 précisez-le avec --fichier-cle.",
                chemin.display()
            ),
            Self::BadCredentials => write!(
                f,
                "mot de passe maître ou fichier-clé incorrects. Vérifiez les deux et réessayez."
            ),
            Self::NoPasswordKeyslot => write!(
                f,
                "ce coffre ne peut pas être ouvert par mot de passe et fichier-clé sur cette \
                 machine."
            ),
            Self::VaultCorrupted => write!(
                f,
                "le fichier coffre a été modifié ou endommagé depuis la dernière ouverture. Des \
                 sauvegardes horodatées existent dans le dossier « backups » à côté du coffre ; \
                 vous pouvez en restaurer une manuellement en la recopiant à la place de \
                 vault.svault."
            ),
            Self::VaultUnreadable(detail) => write!(
                f,
                "le fichier coffre n'a pas pu être lu ({detail}). Ce n'est pas forcément une \
                 corruption : vérifiez que le chemin est correct."
            ),
            Self::Core(e) => write!(f, "{e}"),
            Self::SelectorNotFound(selecteur) => {
                write!(f, "aucune entrée ne correspond à « {selecteur} ».")
            }
            Self::SelectorAmbiguous(selecteur, candidats) => {
                writeln!(
                    f,
                    "« {selecteur} » correspond à plusieurs entrées, précisez :"
                )?;
                for (id, titre) in candidats {
                    writeln!(f, "  {id}  {titre}")?;
                }
                Ok(())
            }
            Self::NoTotp => write!(f, "cette entrée n'a pas de générateur TOTP configuré."),
            Self::InvalidTotpSecret => write!(
                f,
                "le secret TOTP saisi n'est pas un Base32 valide. Vérifiez la saisie."
            ),
            Self::EmptyTitle => write!(f, "le titre ne peut pas être vide."),
            Self::Io(detail) => write!(f, "erreur d'entrée-sortie : {detail}"),
            Self::InvalidGeneratorParams => {
                write!(f, "paramètres de génération invalides.")
            }
            Self::ClipboardUnavailable(detail) => {
                write!(f, "le presse-papiers n'a pas pu être utilisé ({detail}).")
            }
            Self::RemovalNotConfirmed => {
                write!(f, "suppression annulée : confirmation refusée.")
            }
            Self::FenetrePortefeuilleAnnulee => write!(f, "fenêtre fermée sans action"),
            Self::MissingTestPassword => write!(
                f,
                "--mot-de-passe est requis (sidvault-devtest n'a pas de terminal à interroger)."
            ),
            Self::RecoveryKitUnbuildable => write!(
                f,
                "le kit de récupération n'a pas pu être établi : le code QR du fichier-clé est \
                 inencodable. Aucun coffre n'a été créé — un coffre sans kit de récupération \
                 serait un coffre dont la clé de secours n'a jamais été montrée."
            ),
            Self::ImportUnreadable(detail) => write!(
                f,
                "le fichier d'import n'a pas pu être interprété comme le format annoncé \
                 ({detail}). Vérifiez le format choisi avec --format, ou que le fichier est bien \
                 un export non chiffré."
            ),
            Self::InvalidColumnMapping(detail) => write!(
                f,
                "le mapping de colonnes --colonnes est invalide ({detail})."
            ),
            Self::AgentTransport(detail) => write!(
                f,
                "la liaison avec l'agent SidVault s'est interrompue en cours de commande \
                 ({detail}). Vérifiez que l'agent tourne toujours, puis relancez la commande."
            ),
            Self::AgentUnexpectedResponse(requete) => write!(
                f,
                "l'agent SidVault a répondu autre chose que ce qu'attendait la requête \
                 « {requete} ». Cet agent et ce client ne sont probablement pas de la même \
                 version : relancez-les tous les deux depuis la même compilation."
            ),
            Self::AgentNoVault => write!(
                f,
                "l'agent SidVault ne voit aucun coffre. Créez-en un avec « sidvault init », puis \
                 redémarrez l'agent : il ne lit le fichier coffre qu'à son démarrage."
            ),
            Self::AgentVaultLocked => write!(
                f,
                "le coffre détenu par l'agent SidVault s'est verrouillé entre-temps. Relancez la \
                 commande : le mot de passe maître sera redemandé une fois."
            ),
            Self::AgentClientNotAllowed => write!(
                f,
                "l'agent SidVault a refusé cette opération à ce client. Ce n'est pas un problème \
                 de mot de passe : ce binaire n'a pas la classe de confiance qu'exige cette \
                 opération."
            ),
            Self::AgentBusiness(message) => write!(f, "l'agent SidVault a refusé : {message}"),
            Self::AncienneGraineIntrouvable => write!(
                f,
                "ce portefeuille n'a pas d'ancienne phrase à ce rang. Le rang 1 désigne la plus \
                 récemment remplacée."
            ),
            Self::ConflitIntrouvable(nom) => write!(
                f,
                "« {nom} » ne correspond à aucun fichier de conflit de ce coffre. Utilisez « \
                 sidvault lister-conflits » pour voir les noms exacts."
            ),
            Self::BackupNotFound(nom) => write!(
                f,
                "« {nom} » ne correspond à aucune sauvegarde de ce coffre. Utilisez « sidvault \
                 lister-sauvegardes » pour voir les noms exacts."
            ),
            Self::IdentifiantExtensionInvalide => write!(
                f,
                "identifiant d'extension invalide : attendu 32 lettres de « a » à « p », ou \
                 « chrome-extension://<identifiant>/ ». Il se lit dans chrome://extensions \
                 après avoir chargé l'extension"
            ),
            Self::ElevationRequise => write!(
                f,
                "cette commande écrit le manifeste d'hôte natif sous %ProgramFiles%, et exige \
                 donc un terminal administrateur. Ce répertoire n'est pas inscriptible par \
                 votre compte, et c'est délibéré : c'est ce qui empêche un programme \
                 quelconque d'y déclarer sa propre extension"
            ),
            Self::ManifesteHoteNatif { chemin, cause } => write!(
                f,
                "manifeste d'hôte natif inutilisable ({cause}) : {}. Rien n'a été écrit. \
                 Réinstallez SidVault, ou relancez scripts/install.ps1",
                chemin.display()
            ),
        }
    }
}

impl std::error::Error for CliError {}

impl CliError {
    /// Code de sortie du processus pour cette erreur.
    ///
    /// Regroupement volontairement plus modeste que la table complète de
    /// `docs/j2a-spec.md` §6.4 : ce CLI distingue seulement ce qu'un script
    /// appelant ce binaire a intérêt à discriminer sans analyser le texte du
    /// message. Les codes déjà attribués ne sont pas renumérotés pour
    /// accueillir le mode agent — un script existant s'en trouverait cassé
    /// sans avertissement — mais `3` (« agent injoignable ») et `4` (« coffre
    /// verrouillé ») reprennent la valeur que la spécification leur donne.
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::StdinNotATerminal
            | Self::PasswordConfirmationMismatch
            | Self::CreationNotConfirmed
            | Self::RenewalNotConfirmed
            | Self::RemovalNotConfirmed
            | Self::FenetrePortefeuilleAnnulee
            | Self::MissingTestPassword => 2,
            Self::AgentTransport(_)
            | Self::AgentUnexpectedResponse(_)
            | Self::AgentClientNotAllowed => 3,
            Self::BadCredentials | Self::NoPasswordKeyslot | Self::AgentVaultLocked => 4,
            Self::SelectorNotFound(_) => 5,
            Self::SelectorAmbiguous(..) => 6,
            // Même famille que « le coffre n'est pas dans l'état attendu » :
            // ce n'est pas une erreur de saisie de l'utilisateur.
            Self::VaultCorrupted | Self::VaultUnreadable(_) | Self::RewrapVerificationFailed => 7,
            Self::NoTotp => 8,
            Self::InvalidGeneratorParams
            | Self::InvalidTotpSecret
            | Self::EmptyTitle
            | Self::IdentifiantExtensionInvalide => 9,
            Self::ImportUnreadable(_) | Self::InvalidColumnMapping(_) => 10,
            Self::VaultNotFound(_)
            | Self::VaultAlreadyExists(_)
            | Self::KeyfileUnreadable(_)
            | Self::Core(_)
            | Self::Io(_)
            | Self::ClipboardUnavailable(_)
            | Self::AgentNoVault
            | Self::RecoveryKitUnbuildable
            | Self::AgentBusiness(_)
            | Self::ManifesteHoteNatif { .. } => 1,
            Self::BackupNotFound(_)
            | Self::ConflitIntrouvable(_)
            | Self::AncienneGraineIntrouvable => 11,
            // Ne rejoint aucun groupe existant : contrairement aux erreurs
            // ci-dessus, ce n'est ni une saisie invalide, ni un fichier
            // illisible — c'est un préalable manquant, que l'utilisateur lève
            // en relançant depuis un terminal administrateur.
            Self::ElevationRequise => 12,
        }
    }

    /// Traduit une erreur métier de l'agent en erreur du CLI.
    ///
    /// `ErrorKind` porte déjà un message français sans secret : les variantes
    /// qui ont un équivalent exact côté CLI y sont ramenées, pour que
    /// l'utilisateur lise la même phrase et qu'un script reçoive le même code
    /// de sortie dans les deux modes. `EntryNotFound` n'en fait pas partie :
    /// l'agent s'en sert aussi bien pour « cette entrée n'existe pas » que
    /// pour « ce champ est absent de cette entrée », et seul l'appelant sait
    /// laquelle des deux il vient de demander (`crate::agent::session`).
    pub fn from_agent_error(erreur: sidvault_proto::ErrorKind) -> Self {
        use sidvault_proto::ErrorKind as E;
        let message = erreur.to_string();
        match erreur {
            E::InvalidCredentials => Self::BadCredentials,
            E::NoVault => Self::AgentNoVault,
            E::VaultLocked => Self::AgentVaultLocked,
            E::ClientNotAllowed => Self::AgentClientNotAllowed,
            E::InvalidGeneratorParams => Self::InvalidGeneratorParams,
            E::EntryNotFound | E::ProtocolVersionMismatch | E::MalformedFrame | E::Internal => {
                Self::AgentBusiness(message)
            }
        }
    }
}

/// Traduit une erreur du noyau en erreur du CLI.
///
/// Ne renvoie jamais la variante brute `IntegrityFailure` du noyau pour un
/// mauvais mot de passe : le CLI reformule en français ce que l'utilisateur
/// doit faire, comme l'exige `docs/design.md` §8.
impl From<sidvault_core::Error> for CliError {
    fn from(e: sidvault_core::Error) -> Self {
        use sidvault_core::Error;
        // Le message est capturé avant le `match` : certaines branches
        // consomment `e` par valeur, et le noyau garantit déjà que ce
        // message est en français et sans secret (voir sa documentation).
        let message = e.to_string();
        match e {
            Error::IntegrityFailure | Error::NoMatchingKeyslot => Self::BadCredentials,
            Error::VaultCorrupted => Self::VaultCorrupted,
            Error::BadMagic | Error::Malformed | Error::ReservedFieldSet => {
                Self::VaultUnreadable(message)
            }
            Error::InvalidGeneratorParams => Self::InvalidGeneratorParams,
            autre => Self::Core(autre),
        }
    }
}

impl From<SelectorError> for CliError {
    fn from(e: SelectorError) -> Self {
        match e {
            SelectorError::NotFound(selecteur) => Self::SelectorNotFound(selecteur),
            SelectorError::Ambiguous(selecteur, candidats) => {
                Self::SelectorAmbiguous(selecteur, candidats)
            }
        }
    }
}

impl From<std::io::Error> for CliError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e.to_string())
    }
}
