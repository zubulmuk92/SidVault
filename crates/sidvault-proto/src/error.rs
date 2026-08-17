//! Erreurs de codage et de décodage du protocole.

/// Échec de lecture d'une trame ou d'un corps de message.
///
/// Deux variantes, et pas une de plus, parce que `docs/j2a-spec.md` §5.1 n'en
/// distingue que deux au niveau du transport : une longueur hors bornes ferme
/// la connexion **sans réponse**, un corps indécodable reçoit une réponse
/// `MalformedFrame` corrélée avant la fermeture. Toute autre cause est une
/// erreur métier, qui ne passe pas par ce type et laisse la connexion
/// ouverte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CodecError {
    /// Longueur de trame hors bornes : inférieure à 8 octets (la place
    /// minimale de l'identifiant de corrélation), ou supérieure à la taille
    /// maximale admise (64 Mio). On ne se fie jamais à une longueur
    /// contrôlée par l'attaquant pour décider combien lire.
    #[error("longueur de trame hors bornes")]
    FrameOutOfBounds,

    /// Le corps ne se décode pas en message valide.
    #[error("message malformé")]
    Malformed,
}
