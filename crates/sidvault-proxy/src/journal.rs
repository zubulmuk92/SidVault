//! Le journal du relais : un ensemble **clos** de phrases constantes.
//!
//! # Où écrire, quand le navigateur vous a lancé
//!
//! Un hôte natif n'a pas de console : le navigateur lui donne une entrée et
//! une sortie standard qui sont son canal de données, et une sortie d'erreur
//! qu'il capture. Trois destinations étaient donc possibles, et deux sont
//! écartées.
//!
//! **La sortie standard est exclue** : y écrire une ligne de diagnostic
//! corromprait la trame en cours, puisque c'est le canal du protocole.
//!
//! **Un fichier journal est exclu**, et c'est le point qui mérite d'être
//! argumenté plutôt que décrété. Un gestionnaire de mots de passe qui écrit un
//! journal se dote d'un endroit où un secret peut finir par persister — par un
//! ajout futur, un message d'erreur trop bavard, une trame recopiée « pour le
//! débogage ». Le fichier survit au processus, échappe au chiffrement du
//! coffre, et se retrouve dans les sauvegardes. Le relais ne détenant rien
//! (`docs/design.md` §3), un journal persistant lui donnerait la seule mémoire
//! qu'il ne doit pas avoir.
//!
//! **Reste la sortie d'erreur**, et l'hypothèse qu'elle est capturée. C'est
//! précisément pourquoi ce module n'a aucune interpolation : ses textes sont
//! des constantes, choisies dans la liste ci-dessous. Aucune valeur venue de
//! la ligne de commande, du navigateur, du pipe ou d'un message ne peut y
//! entrer — pas un identifiant d'entrée, pas une origine, pas un chemin, et
//! surtout pas le `Debug` d'un message. Ce n'est pas une consigne de
//! rédaction, c'est la forme du type : [`Diagnostic`] ne porte aucun champ, et
//! un test vérifie qu'aucun de ses textes ne contient de marque de
//! substitution.
//!
//! Ce que l'on perd, et il vaut mieux le dire : le diagnostic ne nomme pas
//! l'origine refusée ni le chemin cherché. Le propriétaire les retrouve dans
//! son manifeste d'hôte, qui est l'endroit où il les a écrits.

use std::io::Write;

/// Ce qu'un relais peut avoir à signaler. **Aucune variante ne porte de
/// donnée**, par construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Diagnostic {
    /// Aucun manifeste d'hôte à côté du binaire : rien n'est relayé.
    ManifesteAbsent,
    /// Manifeste présent mais inexploitable.
    ManifesteIllisible,
    /// Manifeste sans origine autorisée : liste à renseigner.
    ManifesteSansOrigine,
    /// Une entrée de la liste n'est pas une origine d'extension.
    ManifesteOrigineInvalide,
    /// Aucune origine appelante n'a été passée en argument.
    OrigineAbsente,
    /// Plusieurs arguments ressemblent à une origine.
    OriginePlusieurs,
    /// L'origine appelante ne figure pas dans la liste.
    OrigineNonAutorisee,
    /// Le processus parent n'est pas un navigateur connu : ce binaire a été
    /// lancé directement plutôt que par Chrome ou Edge (`crate::parent`).
    ParentNonNavigateur,
    /// Le SID de l'utilisateur n'a pas pu être résolu, donc le nom du pipe non
    /// plus.
    SidIntrouvable,
    /// Trame entrante en violation du format : le relais s'arrête, faute de
    /// pouvoir se resynchroniser.
    TrameEntranteRefusee,
    /// Trame entrante lisible mais sans identifiant de corrélation : ignorée,
    /// car aucune réponse ne pourrait l'atteindre.
    TrameEntranteIncorrelable,
    /// Aucun agent n'écoute sur le pipe.
    AgentInjoignable,
    /// L'agent a fermé la connexion sans répondre à la poignée de main.
    AgentRefuse,
    /// L'agent parle une autre version du protocole du pipe.
    VersionProtocoleDifferente,
    /// La connexion à l'agent s'est interrompue en cours de session.
    AgentInterrompu,
    /// La seconde connexion, celle qui écoute les événements, n'a pas pu être
    /// ouverte. Les requêtes sont servies quand même ; ce qui est perdu est la
    /// notification immédiate d'un verrouillage venu d'ailleurs.
    SurveillanceIndisponible,
    /// Une réponse dépasse ce que le native messaging transporte.
    ReponseTropGrande,
    /// L'agent a répondu une variante que le pont ne sait pas exprimer.
    ReponseIllisible,
    /// La sortie standard n'accepte plus rien : le navigateur s'est fermé.
    SortieFermee,
}

impl Diagnostic {
    /// Les dix-neuf diagnostics, pour les tests exhaustifs — même forme que
    /// `sidvault_proto::ErrorKind::ALL`, et pour la même raison : une
    /// énumération de valeurs qu'un test peut parcourir.
    pub const TOUS: [Diagnostic; 19] = [
        Self::ManifesteAbsent,
        Self::ManifesteIllisible,
        Self::ManifesteSansOrigine,
        Self::ManifesteOrigineInvalide,
        Self::OrigineAbsente,
        Self::OriginePlusieurs,
        Self::OrigineNonAutorisee,
        Self::ParentNonNavigateur,
        Self::SidIntrouvable,
        Self::TrameEntranteRefusee,
        Self::TrameEntranteIncorrelable,
        Self::AgentInjoignable,
        Self::AgentRefuse,
        Self::VersionProtocoleDifferente,
        Self::AgentInterrompu,
        Self::SurveillanceIndisponible,
        Self::ReponseTropGrande,
        Self::ReponseIllisible,
        Self::SortieFermee,
    ];

    /// Texte constant de ce diagnostic.
    pub fn texte(self) -> &'static str {
        match self {
            Self::ManifesteAbsent => {
                "aucun manifeste d'hôte natif à côté de ce binaire : rien ne sera relayé"
            }
            Self::ManifesteIllisible => "le manifeste d'hôte natif est illisible",
            Self::ManifesteSansOrigine => {
                "le manifeste d'hôte natif n'autorise aucune origine : liste à renseigner"
            }
            Self::ManifesteOrigineInvalide => {
                "le manifeste d'hôte natif contient une origine qui n'est pas celle d'une \
                 extension : liste entière rejetée"
            }
            Self::OrigineAbsente => "aucune origine appelante n'a été passée : refus",
            Self::OriginePlusieurs => "plusieurs origines appelantes ont été passées : refus",
            Self::OrigineNonAutorisee => "origine appelante hors de la liste autorisée : refus",
            Self::ParentNonNavigateur => {
                "ce processus n'a pas été lancé par un navigateur connu : refus"
            }
            Self::SidIntrouvable => "le SID de l'utilisateur n'a pas pu être résolu",
            Self::TrameEntranteRefusee => "trame entrante invalide : arrêt du relais",
            Self::TrameEntranteIncorrelable => "trame entrante sans identifiant : ignorée",
            Self::AgentInjoignable => "aucun agent SidVault n'écoute sur le pipe",
            Self::AgentRefuse => {
                "l'agent a fermé la connexion sans répondre : ce binaire n'est probablement pas \
                 installé à côté de lui"
            }
            Self::VersionProtocoleDifferente => {
                "l'agent parle une autre version du protocole : redémarrez-le"
            }
            Self::AgentInterrompu => "la connexion à l'agent s'est interrompue",
            Self::SurveillanceIndisponible => {
                "les événements de l'agent ne seront pas transmis : seconde connexion impossible"
            }
            Self::ReponseTropGrande => {
                "une réponse dépasse la taille maximale d'un message de native messaging"
            }
            Self::ReponseIllisible => "réponse inattendue de l'agent",
            Self::SortieFermee => "la sortie standard est fermée : arrêt du relais",
        }
    }
}

/// Écrit un diagnostic sur la sortie d'erreur.
///
/// Le préfixe est constant lui aussi. Un échec d'écriture est ignoré : la
/// sortie d'erreur peut être fermée, et l'incapacité à se plaindre n'est pas
/// une raison de s'arrêter.
pub fn signaler(diagnostic: Diagnostic) {
    let mut sortie = std::io::stderr();
    let _ = writeln!(sortie, "sidvault-proxy : {}", diagnostic.texte());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aucun_texte_ne_porte_de_substitution() {
        for diagnostic in Diagnostic::TOUS {
            let texte = diagnostic.texte();
            assert!(!texte.is_empty(), "{diagnostic:?}");
            for marque in ['{', '}', '%', '$'] {
                assert!(
                    !texte.contains(marque),
                    "{diagnostic:?} porte une marque de substitution : {texte}"
                );
            }
        }
    }

    /// Deux diagnostics qui se raconteraient de la même façon ne serviraient à
    /// rien : c'est le signe qu'ils n'auraient pas dû être deux.
    #[test]
    fn les_textes_sont_tous_distincts() {
        let mut textes: Vec<&str> = Diagnostic::TOUS.iter().map(|d| d.texte()).collect();
        textes.sort_unstable();
        let avant = textes.len();
        textes.dedup();
        assert_eq!(
            avant,
            textes.len(),
            "deux diagnostics portent le même texte"
        );
    }

    /// `TOUS` est écrit à la main : cette longueur échoue si quelqu'un ajoute
    /// une variante sans l'y répertorier, ce qui la ferait échapper aux deux
    /// tests ci-dessus.
    #[test]
    fn l_enumeration_couvre_dix_neuf_diagnostics() {
        assert_eq!(Diagnostic::TOUS.len(), 19);
    }
}
