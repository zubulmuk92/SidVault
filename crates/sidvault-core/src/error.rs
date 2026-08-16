//! Type d'erreur unique de la crate.
//!
//! Les messages sont rédigés pour un lecteur humain, en français, et ne
//! contiennent jamais de donnée secrète (spec §8).

/// Erreurs produites par `sidvault-core`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Le fichier ne commence pas par le magic SidVault.
    #[error("ce fichier n'est pas un coffre SidVault")]
    BadMagic,

    /// La version de format est postérieure à celle prise en charge.
    #[error("version de format non prise en charge : {0}")]
    UnsupportedVersion(u16),

    /// Le fichier est tronqué, ou un champ structurel est incohérent.
    #[error("le fichier coffre est tronqué ou malformé")]
    Malformed,

    /// Un champ réservé du format ne vaut pas zéro.
    #[error("le fichier coffre contient un champ réservé non nul")]
    ReservedFieldSet,

    /// Aucun keyslot n'a pu être ouvert avec les facteurs fournis.
    #[error("aucun keyslot ne correspond aux facteurs fournis")]
    NoMatchingKeyslot,

    /// Une vérification d'authenticité AEAD a échoué.
    #[error("le fichier coffre a été modifié ou endommagé depuis la dernière ouverture")]
    IntegrityFailure,

    /// Les paramètres Argon2 sont hors des bornes admises.
    #[error("paramètres de dérivation invalides")]
    InvalidKdfParams,

    /// L'entrée demandée n'existe pas dans ce coffre.
    #[error("entrée introuvable")]
    EntryNotFound,

    /// Le nombre maximal de keyslots est atteint.
    #[error("le nombre maximal de keyslots est atteint")]
    TooManyKeyslots,

    /// Échec de sérialisation ou de désérialisation du contenu chiffré.
    #[error("le contenu du coffre n'a pas pu être interprété")]
    Serialization,

    /// Une clé de récupération saisie ne respecte pas le format attendu.
    #[error("la clé de récupération est mal formée")]
    MalformedRecoveryKey,

    /// Paramètre de génération incohérent (longueur nulle, jeu de caractères vide…).
    #[error("paramètres de génération invalides")]
    InvalidGeneratorParams,
}

/// Alias de résultat de la crate.
pub type Result<T> = core::result::Result<T, Error>;
