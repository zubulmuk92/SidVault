//! Vocabulaire partagé par l'agent et ses clients.

use serde::{Deserialize, Serialize};

/// Version du protocole. `Hello` exige une **correspondance exacte** : un
/// client d'une autre version est refusé net plutôt que servi partiellement
/// (`docs/j2a-spec.md` §5.4).
pub const PROTOCOL_VERSION: u32 = 1;

/// Classe de confiance d'une connexion.
///
/// Elle est déterminée par le fait que le client linke ou non un moteur de
/// rendu web, et par l'endroit d'où proviennent ses requêtes — **jamais** par
/// le fait qu'il s'exécute ou non sur la même machine (`docs/design.md` §5.2
/// point 3).
///
/// Elle n'est **jamais** auto-déclarée : aucun champ du protocole ne la
/// porte. L'agent l'établit à l'acceptation de la connexion, par le
/// manifeste et l'empreinte du binaire client (`docs/j2a-spec.md` §4.2,
/// §4.2.1), jamais par un champ que le client fournirait lui-même.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TrustClass {
    /// Ne linke aucun moteur de rendu web, et ne s'exécute que sur
    /// invocation délibérée de l'utilisateur. Seule classe autorisée à
    /// transporter le mot de passe maître, les octets du fichier-clé et la
    /// clé de récupération.
    Terminal,
    /// Linke un moteur de rendu web.
    Renderer,
    /// Provient d'une page web, par le proxy. Classe la plus restreinte.
    Browser,
}

impl TrustClass {
    /// Les trois classes, pour les tests exhaustifs.
    pub const ALL: [TrustClass; 3] = [Self::Terminal, Self::Renderer, Self::Browser];

    /// Nom porté par le manifeste d'empreintes (`docs/j2a-spec.md` §4.2.1).
    pub fn as_manifest_str(self) -> &'static str {
        match self {
            Self::Terminal => "terminal",
            Self::Renderer => "renderer",
            Self::Browser => "browser",
        }
    }

    /// Décode un nom de classe du manifeste. Énumération fermée : toute
    /// autre valeur rend le manifeste invalide, jamais une classe par
    /// défaut.
    pub fn from_manifest_str(valeur: &str) -> Option<Self> {
        match valeur {
            "terminal" => Some(Self::Terminal),
            "renderer" => Some(Self::Renderer),
            "browser" => Some(Self::Browser),
            _ => None,
        }
    }
}

/// État de verrouillage observable par un client.
///
/// **Réduit à quatre états pour cette ossature (« spine »)** : l'état
/// `Création en attente` de `docs/j2a-spec.md` §3.1 est délibérément absent,
/// tout comme les messages `CreateVault` / `ConfirmVaultCreation` qui en
/// sont l'unique porte d'entrée et de sortie — la création de coffre reste
/// le rôle du CLI direct (`crates/sidvault-cli`), l'agent suppose un coffre
/// déjà présent. Voir le rapport de ce jalon pour la justification complète.
///
/// L'agent utilise ce même type comme état de sa machine à états : un type
/// unique plutôt que deux types jumeaux reliés par une conversion,
/// précisément pour qu'ils ne puissent jamais diverger d'une variante.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum VaultState {
    /// Aucun fichier coffre n'existe sur disque.
    NoVault,
    /// Verrouillage complet : rien en mémoire.
    Locked,
    /// Verrouillé par un déclencheur automatique. En J2a, la clé est
    /// détruite comme en `Locked` : la distinction porte sur le déclencheur,
    /// conservée pour que J2b sache dans quels cas proposer Windows Hello
    /// seul.
    SessionLocked,
    /// Clé de coffre résidente, métadonnées en clair, corps encore chiffrés.
    Unlocked,
}

impl VaultState {
    /// Les quatre états de cette ossature, pour les tests exhaustifs.
    pub const ALL: [VaultState; 4] = [
        Self::NoVault,
        Self::Locked,
        Self::SessionLocked,
        Self::Unlocked,
    ];

    /// Appartenance à la **famille verrouillée** au sens strict du §3.1 :
    /// exactement `Locked` et `SessionLocked`, les deux seuls états atteints
    /// par un déclencheur de verrouillage et les deux seuls où aucune clé de
    /// coffre ne réside sous une forme utilisable sans authentification
    /// fraîche.
    ///
    /// `NoVault` n'en fait pas partie : il n'y a rien à y verrouiller.
    pub fn is_locked_family(self) -> bool {
        matches!(self, Self::Locked | Self::SessionLocked)
    }
}

impl core::fmt::Display for VaultState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let texte = match self {
            Self::NoVault => "aucun coffre",
            Self::Locked => "verrouillé",
            Self::SessionLocked => "verrouillé-session",
            Self::Unlocked => "déverrouillé",
        };
        f.write_str(texte)
    }
}

/// Origine du manifeste d'empreintes contre lequel l'agent tourne.
///
/// Portée par la réponse `Status` afin qu'un client puisse la relayer plutôt
/// que de laisser croire à une protection qu'il n'a pas (`docs/j2a-spec.md`
/// §4.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ManifestMode {
    /// Manifeste écrit par l'installeur, dans une racine inscriptible par
    /// les seuls administrateurs. N'existe pas encore en J2a (l'installeur
    /// est un jalon ultérieur) : cette variante est conservée pour que le
    /// type ne change pas le jour où il existera.
    Installed,
    /// Manifeste reconstruit à chaque démarrage par balayage du répertoire
    /// de l'agent. **Aucune garantie** contre un attaquant capable d'écrire
    /// à côté de l'agent — seul mode que J2a peut produire.
    Development,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn la_famille_verrouillee_compte_exactement_deux_membres() {
        let membres: Vec<VaultState> = VaultState::ALL
            .iter()
            .copied()
            .filter(|e| e.is_locked_family())
            .collect();
        assert_eq!(membres, vec![VaultState::Locked, VaultState::SessionLocked]);
    }

    #[test]
    fn les_quatre_etats_sont_enumeres() {
        assert_eq!(VaultState::ALL.len(), 4);
    }

    #[test]
    fn les_trois_classes_sont_enumerees() {
        assert_eq!(TrustClass::ALL.len(), 3);
    }

    #[test]
    fn les_classes_font_un_aller_retour_par_le_manifeste() {
        for classe in TrustClass::ALL {
            assert_eq!(
                TrustClass::from_manifest_str(classe.as_manifest_str()),
                Some(classe)
            );
        }
        assert_eq!(TrustClass::from_manifest_str("Terminal"), None);
        assert_eq!(TrustClass::from_manifest_str(""), None);
    }

    #[test]
    fn les_etats_s_affichent_en_francais() {
        assert_eq!(VaultState::SessionLocked.to_string(), "verrouillé-session");
        assert_eq!(VaultState::NoVault.to_string(), "aucun coffre");
    }
}
