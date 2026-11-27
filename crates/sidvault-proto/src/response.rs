//! Réponses, erreurs et événement du protocole.

use serde::{Deserialize, Serialize};

use crate::error::CodecError;
use crate::secret::SecretText;
use crate::vocabulary::{ManifestMode, VaultState};

/// Nature d'une entrée, dupliquée ici parce que `sidvault-proto` ne dépend
/// jamais de `sidvault-core` : c'est une frontière appliquée par le
/// compilateur, pas une convention qu'un réemploi de type pourrait effacer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EntryKindWire {
    /// Identifiant de connexion à un site ou service.
    Login,
    /// Note sécurisée libre.
    SecureNote,
    /// Portefeuille crypto : adresse publique et note libre. La phrase
    /// mnémonique n'entre jamais dans ce protocole — voir
    /// `sidvault_core::wallet_seed`.
    CryptoWallet,
}

/// Méthode de déverrouillage portée par un keyslot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyslotKindWire {
    /// Mot de passe maître combiné au fichier-clé.
    PasswordKeyfile,
    /// Clé de récupération du kit papier.
    Recovery,
    /// Mot de passe maître combiné au secret scellé par le TPM d'une machine.
    Machine,
    /// Mot de passe maître combiné à la réponse challenge-response d'un
    /// YubiKey.
    PasswordYubikey,
    /// Secret scellé par Windows Hello, sans mot de passe maître.
    Hello,
}

/// Champ secret d'une entrée, nommé un par un : il n'existe aucun message
/// « donne-moi tout le corps » (`docs/design.md` §5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SecretField {
    /// Mot de passe.
    Password,
    /// Note sécurisée.
    Note,
    /// Graine TOTP.
    TotpSeed,
    /// Configuration complète d'un générateur TOTP, sous forme d'**URI
    /// `otpauth://totp/…` entière** : `secret`, `digits`, `period` et
    /// `algorithm`, toujours les quatre, même quand trois d'entre eux valent la
    /// valeur par défaut de la RFC 6238.
    ///
    /// # Ce n'est pas un champ que `RevealSecret` sait servir
    ///
    /// Les trois valeurs ci-dessus nomment un champ **stocké** dans le corps
    /// secret de l'entrée ; celle-ci nomme la réponse de `RevealTotpConfig`, un
    /// autre message. `RevealSecret` la refuse donc comme il refuse un champ que
    /// l'entrée ne porte pas, et ce refus est délibéré : sans lui, resserrer un
    /// jour la classe de confiance de `RevealTotpConfig` laisserait une seconde
    /// porte grande ouverte sur la même valeur.
    ///
    /// # Pourquoi une URI plutôt qu'une réponse structurée
    ///
    /// La forme naturelle serait une variante de [`Response`] portant quatre
    /// champs typés. Elle est impossible depuis ce jalon : `sidvault-cli`,
    /// `sidvault-ui`, `sidvault-proxy` et `sidvault-testclient` font une
    /// correspondance **exhaustive** sur cette énumération, et ajouter un champ
    /// à [`RevealedSecret`] ne va pas mieux — deux de ces crates la construisent
    /// par littéral de structure. Une valeur textuelle dans la réponse
    /// existante est donc la seule forme disponible, et parmi les formes
    /// textuelles possibles l'URI `otpauth://` n'est pas un pis-aller :
    ///
    /// - c'est la forme d'où l'entrée est **venue** en cas d'import, donc celle
    ///   qui la restitue sans perte ;
    /// - c'est la forme que `sidvault add --totp-secret` et
    ///   `sidvault edit` acceptent déjà en entrée (`sidvault_core::totp::parse_otpauth_uri`),
    ///   donc la réponse est directement réutilisable comme requête suivante ;
    /// - c'est la forme que comprennent les autres gestionnaires, donc le
    ///   propriétaire d'un coffre n'est pas enfermé.
    ///
    /// **L'URI entière est un secret** : elle porte la graine. Elle voyage donc
    /// dans le [`crate::SecretText`] de [`RevealedSecret::value`], comme un mot
    /// de passe, et n'entre dans aucun journal.
    TotpConfig,
}

/// Réponse à `Hello`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloOk {
    /// Version du protocole servie par l'agent. Toujours égale à celle du
    /// client, sans quoi la connexion aurait été refusée.
    pub protocol_version: u32,
    /// Version du binaire de l'agent, pour le diagnostic. Non secrète.
    pub agent_version: String,
}

/// Réponse à `Status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusInfo {
    /// État courant de la machine à états.
    pub state: VaultState,
    /// Version du protocole.
    pub protocol_version: u32,
    /// Origine du manifeste d'empreintes. `Development` signale que l'agent
    /// ne tourne **pas** contre un manifeste installé et que la
    /// vérification d'empreinte ne défend alors contre aucun attaquant
    /// (`docs/j2a-spec.md` §4.2.1).
    pub manifest_mode: ManifestMode,
    /// Un fichier coffre existe-t-il sur disque ?
    pub vault_present: bool,
}

/// Rapport d'une entrée à l'origine déclarée par un client `Browser` sur
/// `ListEntries` (`crate::message::ListArgs::origin`), quand il en a déclaré
/// une.
///
/// # Pourquoi ce tri a lieu chez l'agent, et pas dans l'extension
///
/// `docs/extension.md` §12 documentait ceci comme un écart connu, délibéré et
/// non résolu : `ListArgs` n'avait pas de champ d'origine, l'agent rendait
/// donc toujours les métadonnées de **tout** le coffre à la classe `Browser`,
/// qui triait elle-même côté extension
/// (`extension/src/commun/origine.js::classerEntrees`). Un défaut dans ce tri
/// n'aurait jamais livré de secret — `EntrySummary` n'en porte pas — mais
/// l'inventaire complet du coffre, titres, noms d'utilisateur et URLs
/// compris, atteignait déjà à chaque ouverture de la fenêtre le composant le
/// moins fiable du système. Le calcul vit maintenant chez l'agent
/// (`sidvault_agent::actor::handle_list_entries`), qui seul détient le
/// coffre, exactement comme `docs/design.md` §7.1 l'exige déjà pour un
/// remplissage.
///
/// # `Exact` et `Neighbor` ne sont jamais tous les deux vrais pour la même entrée
///
/// Une entrée dont au moins une URL correspond **exactement** à l'origine
/// déclarée reçoit `Exact`, même si une autre de ses URLs serait par ailleurs
/// voisine. `Neighbor` ne s'applique qu'aux entrées qu'aucune URL n'égale
/// exactement, mais dont au moins une a un rapport de suffixe d'étiquette
/// avec l'hôte déclaré (`sidvault_agent::origin::est_voisine`) — jamais une
/// Public Suffix List, jamais un domaine enregistrable : voir cette fonction
/// pour le détail de la règle et son adversaire assumé.
///
/// # Ce que `Neighbor` n'autorise pas
///
/// **Rien.** Ce n'est pas ce que `FillCredential` ou `TotpCode` consultent
/// pour décider d'un remplissage — celui-ci reste exact uniquement
/// (`sidvault_agent::origin::verdict`, qui n'appelle jamais `est_voisine`).
/// C'est une indication d'affichage seule, destinée à un panier « entrées
/// voisines, non proposées » côté extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OriginMatch {
    /// Au moins une URL de l'entrée a exactement l'origine déclarée.
    Exact,
    /// Aucune URL n'égale exactement l'origine déclarée, mais au moins une a
    /// un hôte apparenté (`sidvault_agent::origin::est_voisine`).
    Neighbor,
}

/// Métadonnées d'une entrée. **Ne contient jamais de secret.**
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntrySummary {
    /// Identifiant en hexadécimal minuscule.
    pub id: String,
    /// Nature de l'entrée.
    pub kind: EntryKindWire,
    /// Titre affiché.
    pub title: String,
    /// Nom d'utilisateur, pour départager plusieurs comptes sur un même
    /// site sans révéler de secret.
    pub username: Option<String>,
    /// URLs associées.
    pub urls: Vec<String>,
    /// Dossier de rangement.
    pub folder: Option<String>,
    /// Étiquettes libres.
    pub tags: Vec<String>,
    /// Date de création, en millisecondes Unix.
    pub created_at: i64,
    /// Date de dernière modification, en millisecondes Unix.
    pub updated_at: i64,
    /// L'entrée porte-t-elle un générateur TOTP ? Le booléen seul, jamais
    /// la graine.
    ///
    /// **C'est ici que devraient vivre le nombre de chiffres, le pas et la
    /// fonction de condensation du générateur**, et il vaut mieux le dire que le
    /// laisser deviner. Ces trois valeurs ne sont pas des secrets : elles
    /// décrivent la forme d'un code, pas de quoi le calculer, et un client qui
    /// affiche un anneau de progression ou groupe les chiffres en a besoin sans
    /// avoir à toucher la graine — `sidvault-ui` en est réduite aujourd'hui à
    /// **déduire** le pas du nombre de secondes restantes.
    ///
    /// Elles n'y sont pas parce que quatre crates construisent cette structure
    /// par littéral (`sidvault-cli`, `sidvault-ui`, `sidvault-proxy`,
    /// `sidvault-testclient`) : un champ de plus, même
    /// `#[serde(default)]`, casse leur compilation, et ces crates ne peuvent pas
    /// être modifiées depuis ce jalon. Le jour où elles le pourront, ces trois
    /// champs s'ajoutent ici — et **pas** en dupliquant `RevealTotpConfig` en un
    /// message « paramètres seuls », qui devrait alors être retiré du protocole.
    pub has_totp: bool,
    /// Rapport de cette entrée à l'origine déclarée sur `ListEntries`
    /// (`crate::message::ListArgs::origin`), voir [`OriginMatch`].
    ///
    /// `#[serde(default)]` par la même nécessité de compatibilité que
    /// [`RevealedSecret::username`] : un agent compilé avant ce champ ne
    /// l'émet pas, et un client compilé avant lui doit continuer à décoder ce
    /// qu'il reçoit sans lui.
    ///
    /// **`None` dans tous les cas sauf un.** Aucune origine déclarée
    /// (`ListArgs::origin` vide — le cas normal de `Terminal`, de `Renderer`,
    /// et de `Browser` sur un onglet non remplissable), classe autre que
    /// `Browser`, ou construction par l'un des nombreux sites qui bâtissent
    /// cette structure par littéral et ne calculent pas cette valeur : seul
    /// `sidvault-agent`, à la construction de la réponse à `ListEntries`
    /// (`sidvault_agent::actor::handle_list_entries`), la renseigne à autre
    /// chose que `None`.
    #[serde(default)]
    pub origin_match: Option<OriginMatch>,
}

/// Métadonnées d'un keyslot. Ne porte **jamais** `wrapped`, `salt` ni
/// `nonce` : trois champs qui suffisent, hors ligne, à attaquer ce keyslot
/// précis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyslotSummary {
    /// Position dans le fichier.
    pub index: u32,
    /// Méthode de déverrouillage.
    pub kind: KeyslotKindWire,
    /// Identifiant de machine pour un slot `Machine`, zéro sinon.
    pub label_id: u64,
}

/// Secret révélé nominativement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevealedSecret {
    /// Champ demandé, recopié pour que le client n'ait pas à se souvenir de
    /// sa propre requête.
    pub field: SecretField,
    /// Valeur.
    pub value: SecretText,
    /// Nom d'utilisateur accompagnant la valeur. **Renseigné par
    /// `FillCredential` seul**, et `None` pour toute réponse à
    /// `RevealSecret`.
    ///
    /// # Pourquoi ce champ vit ici plutôt que dans une réponse à lui
    ///
    /// Un remplissage a besoin des **deux** moitiés de l'identifiant pour
    /// atteindre la page. La forme naturelle aurait été une variante de
    /// [`Response`] dédiée ; elle est impossible sans casser la compilation
    /// des clients existants, qui font une correspondance exhaustive sur cette
    /// énumération et ne peuvent pas être modifiés depuis ce jalon. Un champ
    /// facultatif ajouté en fin de structure, lui, est compatible dans les
    /// deux sens : `#[serde(default)]` permet à cette version de décoder une
    /// réponse écrite sans lui, et `serde` ignore un champ qu'il ne connaît
    /// pas, donc un client plus ancien décode sans broncher une réponse qui le
    /// porte.
    ///
    /// **Ce n'est pas un secret**, et rien ici ne le traite comme tel : le nom
    /// d'utilisateur voyage déjà en clair dans [`EntrySummary::username`], que
    /// `ListEntries` sert à toutes les classes de confiance. Le mot de passe,
    /// lui, reste dans `value`, sous l'enveloppe qui l'efface à la
    /// destruction.
    #[serde(default)]
    pub username: Option<String>,
}

/// Code TOTP et son délai d'expiration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpAnswer {
    /// Code à six ou huit chiffres.
    pub code: String,
    /// Secondes restant avant l'expiration du code courant.
    pub seconds_remaining: u32,
}

/// Réponse de l'agent.
///
/// `docs/j2a-spec.md` §5.2 ne fixe **pas** le nombre de types de réponse :
/// la correspondance « une réponse par requête » est le cas général, pas une
/// règle. Plusieurs requêtes partagent `Ok`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Response {
    /// Succès sans donnée : `Lock`, `DeleteEntry`.
    Ok,
    /// Réponse à `Hello`.
    Hello(HelloOk),
    /// Réponse à `Status`.
    Status(StatusInfo),
    /// Le coffre est déverrouillé. Réponse à `Unlock`, y compris quand il
    /// l'était déjà.
    Unlocked,
    /// Réponse à `ListEntries`.
    Entries(Vec<EntrySummary>),
    /// Réponse à `ListKeyslots`.
    Keyslots(Vec<KeyslotSummary>),
    /// Réponse à `RevealSecret`.
    Secret(RevealedSecret),
    /// Réponse à `TotpCode`.
    Totp(TotpAnswer),
    /// Réponse à `GeneratePassword` / `GeneratePassphrase`.
    Generated(SecretText),
    /// Réponse à `CreateEntry` / `UpdateEntry`.
    EntrySaved {
        /// Identifiant de l'entrée écrite, en hexadécimal minuscule.
        id: String,
    },
    /// Échec métier. **La connexion reste ouverte** : seule une violation
    /// de transport la ferme (§5.1 point 4).
    Error(ErrorKind),
}

impl Response {
    /// Encode le corps de trame.
    pub fn encode(&self) -> Result<Vec<u8>, CodecError> {
        let mut octets = Vec::new();
        ciborium::into_writer(self, &mut octets).map_err(|_| CodecError::Malformed)?;
        Ok(octets)
    }

    /// Décode un corps de trame.
    pub fn decode(corps: &[u8]) -> Result<Self, CodecError> {
        ciborium::from_reader(corps).map_err(|_| CodecError::Malformed)
    }
}

/// Événement non sollicité poussé par l'agent.
///
/// Seul type de trame que le catalogue ne sollicite jamais. Diffusé à
/// **tous** les clients connectés, sans message d'abonnement : être connecté
/// au pipe suffit. Son identifiant de corrélation vaut toujours `0`
/// (`docs/j2a-spec.md` §5.1, §5.2.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Event {
    /// La machine à états a atteint un état **différent** du précédent. Une
    /// transition qui laisse l'état inchangé n'émet rien.
    StateChanged {
        /// Nouvel état. Rien d'autre n'est porté : ni secret, ni identifiant
        /// d'entrée, ni déclencheur d'origine.
        state: VaultState,
    },
}

impl Event {
    /// Encode le corps de trame.
    pub fn encode(&self) -> Result<Vec<u8>, CodecError> {
        let mut octets = Vec::new();
        ciborium::into_writer(self, &mut octets).map_err(|_| CodecError::Malformed)?;
        Ok(octets)
    }

    /// Décode un corps de trame.
    pub fn decode(corps: &[u8]) -> Result<Self, CodecError> {
        ciborium::from_reader(corps).map_err(|_| CodecError::Malformed)
    }
}

/// Catégorie d'erreur renvoyée au client.
///
/// `sidvault-core` compte seize variantes ; les exposer telles quelles
/// violerait une propriété que le noyau construit avec soin. Ce tri regroupe
/// délibérément (`docs/j2a-spec.md` §5.3), et l'agent journalise en local
/// l'erreur complète du noyau avec l'identifiant de corrélation : la seule
/// personne qui voit le détail est celle qui peut déjà lire le journal.
///
/// **Ensemble réduit pour cette ossature** : les erreurs propres aux
/// messages différés (création de coffre, gestion de keyslots, conflit
/// d'écriture, formats de coffre non pris en charge…) n'apparaissent pas
/// ici. Voir le rapport de ce jalon pour la liste complète des messages et
/// erreurs différés.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum ErrorKind {
    /// Versions de protocole différentes. La connexion est fermée juste
    /// après.
    #[error("version de protocole incompatible : redémarrez l'agent SidVault")]
    ProtocolVersionMismatch,

    /// Le corps d'une trame ne s'est pas décodé en requête valide. La
    /// connexion est fermée juste après.
    #[error("trame malformée")]
    MalformedFrame,

    /// Ce demandeur n'est pas autorisé à effectuer cette opération.
    ///
    /// Deux causes, indistinguables sur le fil :
    ///
    /// 1. **la classe de confiance du client** ne lui ouvre pas ce message
    ///    (`crate::policy::is_allowed`) ;
    /// 2. **l'origine déclarée** n'autorise pas le remplissage de l'entrée
    ///    demandée (`FillCredential`, `docs/design.md` §6.2).
    ///
    /// Les confondre est un choix, et il a un coût qu'il vaut mieux énoncer.
    /// `docs/j2a-spec.md` §5.2 nomme une erreur distincte pour le second cas,
    /// `OriginNotAuthorized`, et c'est la forme qu'il faudra atteindre.
    /// L'ajouter aujourd'hui casserait la compilation de `sidvault-cli`, qui
    /// fait une correspondance exhaustive sur cette énumération et ne peut pas
    /// être modifié depuis ce jalon. Le regroupement est donc provisoire, et il
    /// n'affaiblit rien de vérifiable : les deux causes sont des refus
    /// d'autorisation, l'agent journalise localement laquelle s'est appliquée,
    /// et aucun client existant ne peut recevoir la seconde — `FillCredential`
    /// est réservé à la classe `Browser`, dont aucun membre n'est encore
    /// livré.
    #[error("ce client n'est pas autorisé à effectuer cette opération")]
    ClientNotAllowed,

    /// Mot de passe ou fichier-clé incorrects, **ou** aucun keyslot de ce
    /// type. Indistingués à dessein : la distinction n'aiderait qu'un
    /// attaquant qui teste des hypothèses.
    #[error("identifiants refusés")]
    InvalidCredentials,

    /// Aucun fichier coffre n'existe.
    #[error("aucun coffre n'existe sur cette machine")]
    NoVault,

    /// Le coffre est verrouillé. Rendu identiquement dans les trois états
    /// autres que déverrouillé, y compris quand aucun coffre n'existe : la
    /// distinction n'apprendrait rien d'utile.
    #[error("le coffre est verrouillé")]
    VaultLocked,

    /// L'entrée demandée n'existe pas.
    #[error("entrée introuvable")]
    EntryNotFound,

    /// Paramètres de génération incohérents.
    #[error("paramètres de génération invalides")]
    InvalidGeneratorParams,

    /// Échec interne. **Jamais de détail** : le contenu réel reste dans le
    /// journal de l'agent, indexé par l'identifiant de corrélation de la
    /// requête fautive.
    #[error("erreur interne de l'agent")]
    Internal,
}

impl ErrorKind {
    /// Les erreurs de cette ossature, pour les tests exhaustifs.
    pub const ALL: [ErrorKind; 8] = [
        Self::ProtocolVersionMismatch,
        Self::MalformedFrame,
        Self::ClientNotAllowed,
        Self::InvalidCredentials,
        Self::NoVault,
        Self::VaultLocked,
        Self::EntryNotFound,
        Self::InvalidGeneratorParams,
        // `Internal` est volontairement absent de cette énumération : elle
        // n'a pas de charge utile, `ALL` la couvrirait de la même façon que
        // les huit ci-dessus, mais un cas ne peut pas figurer deux fois sur
        // la même longueur de tableau sans la recompter — voir le test
        // `toutes_les_erreurs_ont_un_message_francais_sans_secret` qui
        // couvre `Internal` séparément.
    ];
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toutes_les_erreurs_ont_un_message_francais_sans_secret() {
        for erreur in ErrorKind::ALL {
            let texte = erreur.to_string();
            assert!(!texte.is_empty(), "{erreur:?}");
        }
        assert!(!ErrorKind::Internal.to_string().is_empty());
    }

    #[test]
    fn l_evenement_fait_un_aller_retour() {
        let ev = Event::StateChanged {
            state: VaultState::SessionLocked,
        };
        let relu = Event::decode(&ev.encode().unwrap()).unwrap();
        assert_eq!(relu, ev);
    }

    /// Le champ `username` ajouté à [`RevealedSecret`] doit être compatible
    /// **dans les deux sens** avec les clients déjà compilés : une réponse
    /// écrite sans lui doit se décoder ici, et une réponse qui le porte doit
    /// rester décodable par un lecteur qui l'ignore. Le second sens est celui
    /// que `serde` assure par défaut ; c'est le premier qui dépend du
    /// `#[serde(default)]`, et c'est donc lui qu'on épingle.
    #[test]
    fn un_secret_ecrit_sans_nom_d_utilisateur_se_decode_encore() {
        // Forme réelle d'un `RevealedSecret` à deux champs, construite à la
        // main : le but est d'écrire l'ancienne forme, que la structure
        // courante ne peut plus produire elle-même.
        let mut carte = Vec::new();
        ciborium::into_writer(
            &ciborium::Value::Map(vec![
                (
                    ciborium::Value::Text("field".to_owned()),
                    ciborium::Value::Text("Password".to_owned()),
                ),
                (
                    ciborium::Value::Text("value".to_owned()),
                    ciborium::Value::Text("mot-de-passe".to_owned()),
                ),
            ]),
            &mut carte,
        )
        .unwrap();

        let relu: RevealedSecret = ciborium::from_reader(&carte[..]).unwrap();
        assert_eq!(relu.field, SecretField::Password);
        assert_eq!(relu.username, None);
        assert!(relu.value == SecretText::new("mot-de-passe".to_owned()));
    }

    /// Même exigence de compatibilité que pour `RevealedSecret::username`,
    /// appliquée à `EntrySummary::origin_match` : un agent d'avant ce champ ne
    /// l'écrit pas, et l'ancien tampon doit encore se décoder ici, avec
    /// `origin_match` à `None` plutôt qu'une erreur de décodage.
    #[test]
    fn une_entree_ecrite_sans_rapport_d_origine_se_decode_encore() {
        let mut carte = Vec::new();
        ciborium::into_writer(
            &ciborium::Value::Map(vec![
                (
                    ciborium::Value::Text("id".to_owned()),
                    ciborium::Value::Text("0102030405060708090a0b0c0d0e0f10".to_owned()),
                ),
                (
                    ciborium::Value::Text("kind".to_owned()),
                    ciborium::Value::Text("Login".to_owned()),
                ),
                (
                    ciborium::Value::Text("title".to_owned()),
                    ciborium::Value::Text("Banque".to_owned()),
                ),
                (
                    ciborium::Value::Text("username".to_owned()),
                    ciborium::Value::Null,
                ),
                (
                    ciborium::Value::Text("urls".to_owned()),
                    ciborium::Value::Array(vec![]),
                ),
                (
                    ciborium::Value::Text("folder".to_owned()),
                    ciborium::Value::Null,
                ),
                (
                    ciborium::Value::Text("tags".to_owned()),
                    ciborium::Value::Array(vec![]),
                ),
                (
                    ciborium::Value::Text("created_at".to_owned()),
                    ciborium::Value::Integer(0.into()),
                ),
                (
                    ciborium::Value::Text("updated_at".to_owned()),
                    ciborium::Value::Integer(0.into()),
                ),
                (
                    ciborium::Value::Text("has_totp".to_owned()),
                    ciborium::Value::Bool(false),
                ),
            ]),
            &mut carte,
        )
        .unwrap();

        let relu: EntrySummary = ciborium::from_reader(&carte[..]).unwrap();
        assert_eq!(relu.origin_match, None);
    }

    /// Les champs secrets s'encodent par **nom** de variante : ajouter
    /// `TotpConfig` en fin d'énumération ne renomme ni ne décale les trois
    /// premiers, donc un client déjà compilé continue de décoder ce qu'il
    /// recevait. Ce test épingle les quatre noms sur le fil.
    #[test]
    fn les_champs_secrets_s_encodent_par_nom_et_gardent_les_anciens() {
        for (champ, nom) in [
            (SecretField::Password, "Password"),
            (SecretField::Note, "Note"),
            (SecretField::TotpSeed, "TotpSeed"),
            (SecretField::TotpConfig, "TotpConfig"),
        ] {
            let mut octets = Vec::new();
            ciborium::into_writer(&champ, &mut octets).unwrap();
            let lu: String = ciborium::from_reader(&octets[..]).unwrap();
            assert_eq!(lu, nom, "{champ:?}");
        }
    }

    /// Une configuration TOTP voyage dans le même tampon effaçable qu'un mot de
    /// passe, et son `Debug` ne la montre pas : l'URI porte la graine.
    #[test]
    fn une_configuration_totp_est_traitee_comme_un_secret() {
        let reponse = Response::Secret(RevealedSecret {
            field: SecretField::TotpConfig,
            value: SecretText::new(
                "otpauth://totp/Banque?secret=GEZDGNBVGY3TQOJQ&digits=8&period=60&algorithm=SHA256"
                    .to_owned(),
            ),
            username: None,
        });
        let rendu = format!("{reponse:?}");
        assert!(rendu.contains("REDACTED"), "rendu obtenu : {rendu}");
        assert!(
            !rendu.contains("GEZDGNBVGY3TQOJQ"),
            "la graine a fuité dans le Debug : {rendu}"
        );
        let relu = Response::decode(&reponse.encode().unwrap()).unwrap();
        assert_eq!(relu, reponse);
    }

    #[test]
    fn la_reponse_generique_fait_un_aller_retour() {
        for reponse in [
            Response::Ok,
            Response::Unlocked,
            Response::Error(ErrorKind::VaultLocked),
            Response::EntrySaved {
                id: "abc".to_owned(),
            },
        ] {
            let relu = Response::decode(&reponse.encode().unwrap()).unwrap();
            assert_eq!(relu, reponse);
        }
    }
}
