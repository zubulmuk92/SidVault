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

    /// Un keyslot du bon type existe mais aucun ne s'ouvre avec les facteurs
    /// fournis (mot de passe, fichier-clé ou secret de machine incorrect).
    ///
    /// Portée volontairement restreinte à la seule phase de résolution des
    /// facteurs (`resoudre_cle_de_coffre`, `crate::vault`) : elle ne dit
    /// rien, et n'a jamais rien dit, sur l'état du contenu chiffré du
    /// coffre une fois la clé retrouvée — c'est [`Error::VaultCorrupted`]
    /// qui couvre cette phase distincte depuis que `LockedVault::unlock`
    /// les sépare (`docs/j2a-spec.md` §2.5).
    #[error("le fichier coffre a été modifié ou endommagé depuis la dernière ouverture")]
    IntegrityFailure,

    /// La clé de coffre a été retrouvée avec succès à partir d'un keyslot,
    /// mais le contenu chiffré du coffre ne s'authentifie pas ensuite :
    /// l'index a échoué à l'authentification AEAD, ou l'index et les
    /// enregistrements d'entrée décrivent des ensembles différents.
    ///
    /// À ne jamais confondre avec [`Error::IntegrityFailure`], qui ne dit
    /// rien sur la validité des facteurs fournis : cette variante-ci ne
    /// peut être atteinte qu'après qu'un keyslot s'est correctement ouvert,
    /// donc quiconque l'observe détient déjà la clé de coffre — elle ne
    /// révèle rien de plus à un attaquant qui ne la détiendrait pas. C'est
    /// cette distinction qui permet de proposer une restauration de
    /// sauvegarde en toute confiance, ce qu'un simple `IntegrityFailure` ne
    /// permettait pas (`docs/j2a-spec.md` §2.5, §5.3).
    #[error("le coffre a été déverrouillé mais son contenu est corrompu ou incohérent")]
    VaultCorrupted,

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

    /// Aucun keyslot n'existe à la position demandée.
    #[error("aucun keyslot n'existe à cette position")]
    NoSuchKeyslot,

    /// Retirer ce keyslot laisserait le coffre sans aucun moyen d'ouverture
    /// depuis une machine non enrôlée ni via le kit de récupération.
    #[error(
        "retirer ce keyslot ne laisserait plus aucun moyen d'ouvrir le coffre depuis une autre \
         machine ni de le récupérer : conservez au moins un mot de passe + fichier-clé ou une \
         clé de récupération avant de continuer"
    )]
    WouldStrandVault,

    /// Un keyslot mot de passe + fichier-clé ou de récupération existe déjà :
    /// ces types ne peuvent être présents qu'une seule fois à la fois.
    #[error(
        "un keyslot de ce type existe déjà dans ce coffre ; utilisez le renouvellement dédié \
         plutôt que d'en ajouter un second"
    )]
    DuplicateKeyslotKind,

    /// Une phrase mnémonique BIP-39 soumise n'a pas une longueur admise par
    /// la norme (12, 15, 18, 21 ou 24 mots).
    #[cfg(feature = "wallet-seed")]
    #[error(
        "cette phrase mnémonique n'a pas une longueur valide : il faut 12, 15, 18, 21 ou 24 mots"
    )]
    MnemonicWordCount,

    /// Un des mots de la phrase ne figure pas dans la liste BIP-39 anglaise.
    ///
    /// Ne dit pas lequel, ni à quelle position : ce message peut s'afficher
    /// dans une fenêtre que quelqu'un d'autre regarde.
    #[cfg(feature = "wallet-seed")]
    #[error("un des mots de cette phrase n'appartient pas à la liste BIP-39 anglaise")]
    MnemonicUnknownWord,

    /// Les mots sont tous légitimes et la longueur est bonne, mais la somme
    /// de contrôle que la norme place en fin de phrase ne correspond pas.
    ///
    /// C'est le refus qui rattrape une faute de recopie ayant atterri sur un
    /// autre mot de la liste — la seule que les deux contrôles précédents
    /// laissent passer.
    #[cfg(feature = "wallet-seed")]
    #[error(
        "les mots de cette phrase sont valides, mais leur somme de contrôle BIP-39 ne l'est \
         pas : c'est presque toujours une faute de recopie"
    )]
    MnemonicChecksum,

    /// Le fichier des graines de portefeuille est tronqué, malformé, ou ne
    /// commence pas par son magic propre.
    #[cfg(feature = "wallet-seed")]
    #[error("le fichier des graines de portefeuille est tronqué ou malformé")]
    WalletSeedFileMalformed,

    /// Aucune graine n'est enregistrée pour cette entrée.
    #[cfg(feature = "wallet-seed")]
    #[error("aucune graine de portefeuille n'est enregistrée pour cette entrée")]
    WalletSeedNotFound,

    /// L'historique des phrases remplacées de ce portefeuille est plein.
    /// Le remplacement est refusé plutôt que de supprimer la plus ancienne :
    /// une phrase remplacée protège peut-être encore des fonds.
    #[cfg(feature = "wallet-seed")]
    #[error(
        "ce portefeuille garde déjà le nombre maximal d'anciennes phrases : le remplacement est \
         refusé, rien n'a été supprimé"
    )]
    HistoriqueGrainePlein,
}

/// Alias de résultat de la crate.
pub type Result<T> = core::result::Result<T, Error>;
