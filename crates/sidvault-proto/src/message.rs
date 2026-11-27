//! Catalogue des requêtes.
//!
//! **Ensemble réduit pour cette ossature (« spine »).** `docs/j2a-spec.md`
//! §5.2 catalogue vingt et un messages ; cette crate n'en implémente que
//! seize — les treize de l'ossature initiale, plus `RequestUnlockWindow`
//! depuis que l'agent possède sa fenêtre de déverrouillage native, plus
//! `FillCredential` qui porte la moitié protocolaire du remplissage
//! automatique, plus `RevealTotpConfig` qui rend enfin lisibles les paramètres
//! d'un générateur TOTP existant. Les sept messages encore différés (`CreateVault`,
//! `ConfirmVaultCreation`, `CopyToClipboard`, `AddKeyslot`, `RemoveKeyslot`,
//! `ChangeMasterPassword`, `RenewRecoveryKey`) n'ont aucune trace ici : ni
//! variante d'énumération, ni champ, ni branche de correspondance — ils
//! entreront avec leurs propres types le jour où un jalon les prendra.
//!
//! **Les variantes s'ajoutent en fin d'énumération, jamais au milieu.** Les
//! énumérations de ce module s'encodent par **nom** de variante en CBOR (ce
//! que fait `serde` pour une énumération sans `#[repr]` ni indice explicite),
//! donc insérer une variante ne décale rien sur le fil ; mais réordonner ou
//! renommer casserait la compatibilité binaire avec un client déjà compilé.

use serde::{Deserialize, Serialize};

use crate::error::CodecError;
use crate::response::{EntryKindWire, SecretField};
use crate::secret::{SecretBlob, SecretText};

/// Type d'une requête, indépendamment de ses champs.
///
/// C'est la seule chose que l'agent décode avant d'appliquer la table
/// d'autorisation du §4.3 : les champs propres au message restent une
/// chaîne d'octets opaque jusqu'à ce que la requête soit autorisée.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RequestKind {
    /// Premier message obligatoire de toute connexion.
    Hello,
    /// État de l'agent.
    Status,
    /// Verrouillage manuel.
    Lock,
    /// Déverrouillage par mot de passe maître et fichier-clé.
    Unlock,
    /// Métadonnées des entrées.
    ListEntries,
    /// Métadonnées des keyslots.
    ListKeyslots,
    /// Révélation nominative d'un champ secret.
    RevealSecret,
    /// Calcul d'un code TOTP.
    ///
    /// **Soumis aux mêmes règles d'origine que [`Self::FillCredential`] quand
    /// il vient d'un client `Browser`** (`docs/design.md` §6.2 point 6). Le
    /// message reste ouvert aux trois classes — c'est `RevealTotpConfig`, la
    /// graine, qui est fermé à `Browser` — mais un code à usage unique est le
    /// second facteur d'authentification, et **c'est le code, non la graine, qui
    /// sert à se connecter**. Le servir sans condition à une page revenait donc
    /// à verrouiller la porte en laissant les clés sur le palier : `ListEntries`
    /// est lui aussi ouvert à `Browser`, donc un client de cette classe pouvait
    /// énumérer le coffre puis réclamer le code vivant de chaque entrée.
    TotpCode,
    /// Génération d'un mot de passe.
    GeneratePassword,
    /// Génération d'une phrase de passe.
    GeneratePassphrase,
    /// Création d'une entrée.
    CreateEntry,
    /// Modification d'une entrée.
    UpdateEntry,
    /// Suppression d'une entrée.
    DeleteEntry,
    /// Demande à l'agent de faire apparaître sa **propre** fenêtre de
    /// déverrouillage native. Ne porte aucun secret, dans aucun sens
    /// (`docs/j2a-spec.md` §5.2) : c'est ce qui en fait la seule voie de
    /// déverrouillage d'un client qui linke un moteur de rendu web.
    RequestUnlockWindow,
    /// Remplissage automatique d'un formulaire de connexion, soumis aux
    /// règles d'origine de `docs/design.md` §6.2.
    ///
    /// **N'est pas un `RevealSecret` déguisé, et la distinction est la raison
    /// même de son existence.** `RevealSecret` reste interdit à la classe
    /// `Browser` (`crate::policy`) afin qu'une extension ou un proxy
    /// compromis ne puisse pas énumérer le coffre. Mais un remplissage a
    /// besoin d'un identifiant en clair sur la page. Ce message est la
    /// réconciliation des deux : il ne sert **que** l'entrée dont l'origine
    /// enregistrée correspond **exactement** à l'origine déclarée, et un
    /// refus n'apprend rien de plus qu'un « non ».
    FillCredential,
    /// Révélation de la configuration **complète** d'un générateur TOTP
    /// existant : graine, nombre de chiffres, pas et fonction de condensation,
    /// d'un seul coup.
    ///
    /// **Pourquoi un message à part plutôt qu'un champ de plus sur
    /// `RevealSecret`.** `RevealSecret` nomme un **champ stocké** de l'entrée
    /// (`SecretField`) et rend sa valeur ; il rend déjà la graine seule, sous
    /// `SecretField::TotpSeed`, et c'est tout ce qu'il sait faire. Or les trois
    /// paramètres qui accompagnent cette graine ne sont lisibles par aucun
    /// message : `EntrySummary` n'expose qu'un booléen `has_totp`. La
    /// conséquence est visible dans deux clients livrés — `sidvault edit` route
    /// toute entrée à générateur vers son mode direct, et la fenêtre de bureau
    /// refuse cette édition — parce que réécrire le générateur aux valeurs par
    /// défaut de la RFC casserait silencieusement un générateur importé à huit
    /// chiffres ou en SHA-256, et son propriétaire ne le découvrirait qu'à sa
    /// prochaine connexion au service.
    ///
    /// Un message distinct plutôt qu'une valeur de plus dans `SecretField`
    /// parce que la table d'autorisation (`crate::policy`) est indexée par
    /// **type de message** : c'est la seule granularité à laquelle une décision
    /// de confiance sur la graine puisse être prise — et un jour resserrée —
    /// sans qu'un champ d'un autre message ne la contourne.
    RevealTotpConfig,
    /// Copie du fichier coffre chiffré vers une destination choisie par le
    /// client. Aucun déchiffrement : voir la documentation de
    /// [`crate::message::ExportVaultArgs`].
    ExportVault,
    /// Active le déverrouillage par Windows Hello sur cette machine.
    ///
    /// **Sans champ, dans aucun sens** : l'agent tire lui-même le secret, le
    /// fait sceller par une clé Windows Hello (ce qui affiche l'invite du
    /// système) et l'inscrit dans un keyslot. Le demandeur n'apprend que
    /// l'issue, jamais le secret.
    EnableHello,
    /// Désactive le déverrouillage par Windows Hello sur cette machine.
    DisableHello,
}

impl RequestKind {
    /// Les dix-neuf requêtes de cette ossature, pour les tests exhaustifs.
    pub const ALL: [RequestKind; 19] = [
        Self::Hello,
        Self::Status,
        Self::Lock,
        Self::Unlock,
        Self::ListEntries,
        Self::ListKeyslots,
        Self::RevealSecret,
        Self::TotpCode,
        Self::GeneratePassword,
        Self::GeneratePassphrase,
        Self::CreateEntry,
        Self::UpdateEntry,
        Self::DeleteEntry,
        Self::RequestUnlockWindow,
        Self::FillCredential,
        Self::RevealTotpConfig,
        Self::ExportVault,
        Self::EnableHello,
        Self::DisableHello,
    ];
}

/// Corps de trame d'une requête : un type et une charge utile **opaque**.
///
/// Une trame de requête porte un `RequestEnvelope`. Lire ces octets ne les
/// interprète pas : c'est ce qui rend vérifiable la règle du §4.3 selon
/// laquelle un message réservé à `Terminal` est refusé **avant même le
/// décodage de ses propres champs**.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestEnvelope {
    /// Type de la requête.
    pub kind: RequestKind,
    /// Encodage CBOR des champs propres au message.
    #[serde(with = "serde_bytes")]
    pub payload: Vec<u8>,
}

/// Motif d'une révélation, valeur close plutôt que texte libre.
///
/// Le champ existe et transite dès ce jalon, pour que la piste d'audit
/// promise par `docs/design.md` §5.1 soit réalisable sans révision du
/// protocole. Son exploitation dans un journal est différée
/// (`docs/j2a-spec.md` §10 point 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RevealReason {
    /// Repli manuel, l'utilisateur ayant demandé la valeur explicitement.
    ManualFallback,
    /// Remplissage automatique d'un formulaire.
    Autofill,
    /// Copie vers le presse-papiers.
    Copy,
    /// Affichage à l'écran.
    Display,
}

/// Champs de `Hello`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloArgs {
    /// Version du protocole parlée par le client.
    pub protocol_version: u32,
}

/// Champs de `Unlock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnlockArgs {
    /// Mot de passe maître.
    pub master_password: SecretText,
    /// Octets du fichier-clé. **Aucun chemin** : le client a lu ce fichier
    /// pour son propre compte, sur un chemin que l'agent ne voit jamais.
    pub keyfile: SecretBlob,
}

/// Champs de `ListEntries`.
///
/// # Pourquoi `origin`, et pourquoi si tard
///
/// Jusqu'ici ce message rendait toujours les métadonnées de **tout** le
/// coffre — réduites par `folder`, `tag` et `search`, jamais par origine — et
/// un client `Browser` triait lui-même côté extension
/// (`extension/src/commun/origine.js::classerEntrees`). `docs/extension.md`
/// §12 documentait cet écart comme délibéré et non résolu : rien de secret ne
/// fuyait par ce chemin, `EntrySummary` n'en porte pas, mais l'inventaire
/// complet du coffre — titres, noms d'utilisateur, URLs — atteignait à chaque
/// ouverture de la fenêtre le composant le moins fiable du système
/// (`docs/design.md` §7.1). Ce champ ferme l'écart : c'est maintenant l'agent
/// qui filtre (`sidvault_agent::actor::handle_list_entries`), avant que la
/// classe `Browser` ne voie quoi que ce soit.
///
/// # Pourquoi `#[serde(default)]`, et ce que l'absence veut dire
///
/// Même leçon que [`TotpArgs::origin`] et [`FillArgs::origin`] : un client
/// compilé avant ce champ ne l'émet pas, et doit continuer à se décoder. Un
/// champ absent donne donc la chaîne **vide**, que l'agent traite comme « non
/// déclarée » — jamais comblée par une autre valeur, jamais interprétée comme
/// « aucune restriction ». Pour `Terminal` et `Renderer`, qui n'ont pas de
/// page, c'est la seule valeur honnête ; l'agent refuse une origine non vide
/// venue d'elles, comme il le fait déjà pour `TotpCode`
/// (`sidvault_agent::actor::handle_totp`).
///
/// # Pourquoi ce n'est pas un secret, ni un verdict pré-calculé
///
/// `origin`, ici comme sur `FillArgs` et `TotpArgs`, est un **fait** rapporté
/// par le navigateur pour l'onglet courant — jamais une valeur calculée par un
/// script de page (`docs/design.md` §6.2 point 3) — et non une capacité :
/// elle ne fait que réduire ce que l'agent renvoie, elle n'ouvre l'accès à
/// rien que la classe `Browser` n'obtenait déjà en listant tout le coffre.
/// Et comme sur ces deux messages, il n'existe ici aucun champ où un client
/// écrirait un tri ou un verdict déjà calculé (`docs/design.md` §7.1) : le
/// classement — exact, voisin, ou hors de propos — est entièrement recalculé
/// par l'agent, sur `EntrySummary::origin_match`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListArgs {
    /// Filtre sur le dossier.
    pub folder: Option<String>,
    /// Filtre sur une étiquette.
    pub tag: Option<String>,
    /// Recherche libre sur le titre, le nom d'utilisateur et les URLs.
    pub search: Option<String>,
    /// Origine déclarée par le client, pour un tri côté agent. Chaîne vide :
    /// non déclarée — jamais « aucune restriction ».
    #[serde(default)]
    pub origin: String,
}

/// Champs de `RevealSecret`.
///
/// **Sans champ d'origine navigateur** : aucun client `Browser` n'existe
/// dans cette ossature (le proxy est hors périmètre, §7 de
/// `docs/j2a-spec.md`), et `RevealSecret` lui est de toute façon refusé par
/// la table d'autorisation avant même la question de l'origine. Ajouter ce
/// champ maintenant serait une capacité que rien ne testerait.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevealArgs {
    /// Identifiant complet de l'entrée, en hexadécimal minuscule.
    pub id: String,
    /// Champ réclamé, nommément.
    pub field: SecretField,
    /// Motif de la demande.
    pub reason: RevealReason,
}

/// Champs de `TotpCode`.
///
/// # Deux origines, exactement comme [`FillArgs`], et pour la même raison
///
/// Un code à usage unique est le second facteur d'authentification : c'est lui,
/// et non la graine, qui sert à se connecter. Un message qui ne portait qu'un
/// identifiant d'entrée était donc, pour un client de classe `Browser`, un
/// oracle à seconds facteurs — d'autant que `ListEntries` lui est ouvert et lui
/// livre les identifiants. `docs/design.md` §6.2 point 6 exige la symétrie :
/// pour cette classe, l'agent applique à `TotpCode` le verdict d'origine qu'il
/// applique déjà au mot de passe (`sidvault_agent::origin`).
///
/// `origin` est l'origine du **cadre** portant le champ à remplir, `top_origin`
/// celle du **document de premier niveau** — celle que l'utilisateur lit dans sa
/// barre d'adresse. Toutes deux sont des **faits** rapportés par le navigateur,
/// jamais des valeurs calculées par un script de page (§6.2 point 3), et il
/// n'existe ici, comme sur [`FillArgs`], aucun champ où écrire un verdict
/// pré-calculé.
///
/// # Pourquoi les deux champs sont `#[serde(default)]`, et ce que l'absence veut dire
///
/// Ce message existe depuis l'ossature initiale et trois clients livrés
/// l'envoyaient sans origine : un client compilé avant ces champs ne les émet
/// pas, et doit continuer à se décoder. Un champ absent donne donc la chaîne
/// **vide**.
///
/// La leçon déjà tirée sur [`FillArgs::top_origin`] vaut ici deux fois, et c'est
/// tout le sujet : une chaîne vide n'est **jamais** comblée — ni par l'autre
/// origine, ni par « pas de page, donc pas de contrôle ». Si l'omission valait
/// « aucune restriction », omettre le champ serait exactement le contournement
/// que ce champ existe pour fermer. C'est l'agent qui tranche, en fonction de la
/// classe de la connexion — obligatoires pour `Browser`, **interdites** pour
/// `Terminal` et `Renderer`, qui n'ont aucune page dont elles pourraient
/// honnêtement déclarer l'origine (`docs/j2a-spec.md` §5.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpArgs {
    /// Identifiant complet de l'entrée.
    pub id: String,
    /// Origine du **cadre** qui porte le champ à remplir. Chaîne vide : non
    /// déclarée — jamais « celle du sommet », jamais « aucune restriction ».
    #[serde(default)]
    pub origin: String,
    /// Origine du **document de premier niveau**. Chaîne vide : non déclarée —
    /// jamais « celle du cadre », jamais « le cadre est de premier niveau ».
    #[serde(default)]
    pub top_origin: String,
}

impl TotpArgs {
    /// Demande de code **sans aucune origine déclarée**, telle qu'un client
    /// `Terminal` ou `Renderer` doit la formuler.
    ///
    /// Ces deux classes n'ont pas de page : ce sont les surfaces qui montrent le
    /// coffre à son propriétaire, et `docs/j2a-spec.md` §5.2 tient une origine
    /// déclarée par elles pour **interdite**, non pour facultative. L'agent
    /// refuse donc leur demande dès qu'elle porte une origine — d'où ce
    /// constructeur, qui laisse les deux champs vides en un seul endroit plutôt
    /// que trois fois de suite dans trois clients.
    pub fn without_origin(id: String) -> Self {
        Self {
            id,
            origin: String::new(),
            top_origin: String::new(),
        }
    }
}

/// Champs de `RevealTotpConfig`.
///
/// **Aucun sélecteur de champ**, contrairement à [`RevealArgs`] : ce message
/// rend une configuration entière ou rien. Un sélecteur laisserait croire qu'on
/// peut obtenir les paramètres sans la graine ; on ne peut pas, et l'endroit où
/// cette capacité-là devra vivre est `EntrySummary` — des métadonnées, servies
/// à toutes les classes — pas ici.
///
/// `reason` a le même rôle que dans [`RevealArgs`] : nommer le motif de la
/// demande pour la piste d'audit de `docs/design.md` §5.1, en valeur close
/// plutôt qu'en texte libre.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevealTotpArgs {
    /// Identifiant complet de l'entrée, en hexadécimal minuscule.
    pub id: String,
    /// Motif de la demande.
    pub reason: RevealReason,
}

/// Champs de `GeneratePassword`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratePasswordArgs {
    /// Longueur demandée.
    pub length: u32,
    /// Inclure les minuscules.
    pub lowercase: bool,
    /// Inclure les majuscules.
    pub uppercase: bool,
    /// Inclure les chiffres.
    pub digits: bool,
    /// Inclure les symboles.
    pub symbols: bool,
    /// Exclure les caractères ambigus.
    pub exclude_ambiguous: bool,
}

/// Champs de `GeneratePassphrase`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratePassphraseArgs {
    /// Nombre de mots.
    pub word_count: u32,
    /// Séparateur entre les mots.
    pub separator: char,
    /// Mettre chaque mot en capitale initiale.
    pub capitalize: bool,
    /// Ajouter un chiffre final.
    pub append_digit: bool,
}

/// Générateur TOTP soumis par un client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpDraft {
    /// Graine, telle que saisie en Base32 par l'utilisateur. L'agent la
    /// décode : le client ne fait aucune cryptographie.
    pub secret_base32: SecretText,
    /// Nombre de chiffres, 6 ou 8.
    pub digits: u8,
    /// Durée d'un pas, en secondes.
    pub period_secs: u32,
    /// Nom de la fonction de condensation : `sha1`, `sha256` ou `sha512`.
    pub algorithm: String,
}

/// Corps secret soumis par un client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntrySecretDraft {
    /// Mot de passe.
    pub password: Option<SecretText>,
    /// Note.
    pub note: Option<SecretText>,
    /// Générateur TOTP.
    pub totp: Option<TotpDraft>,
}

/// Champs de `CreateEntry` et `UpdateEntry`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryDraft {
    /// Identifiant à modifier. `None` pour une création : c'est l'agent qui
    /// tire l'identifiant, jamais le client.
    pub id: Option<String>,
    /// Nature de l'entrée.
    pub kind: EntryKindWire,
    /// Titre.
    pub title: String,
    /// Nom d'utilisateur.
    pub username: Option<String>,
    /// URLs.
    pub urls: Vec<String>,
    /// Dossier.
    pub folder: Option<String>,
    /// Étiquettes.
    pub tags: Vec<String>,
    /// Corps secret.
    pub secret: EntrySecretDraft,
}

/// Champs de `FillCredential`.
///
/// # Ce que ces deux champs sont, et ce qu'ils ne sont pas
///
/// `origin` est l'origine de la page, **telle que le navigateur la rapporte
/// pour l'onglet** — jamais une valeur calculée par un script de contenu
/// (`docs/design.md` §6.2 point 3). Elle est faite de faits bruts et de rien
/// d'autre : schéma, hôte, port éventuel. **Aucun champ « domaine
/// enregistrable déjà calculé » n'existe ici**, et c'est structurel
/// (`docs/j2a-spec.md` §5.2) : il n'y a pas d'endroit où un client pourrait
/// écrire un verdict pré-calculé, donc l'inversion de la décision de sécurité
/// vers le composant le plus exposé n'est pas committable par erreur plus
/// tard. La forme exacte acceptée, et tout ce qui est refusé, sont dans
/// `sidvault_agent::origin`.
///
/// `id` désigne l'entrée, nommément, comme pour `RevealSecret` : **ce message
/// n'est pas une recherche**. Le client a déjà obtenu ses candidats par
/// `ListEntries`, qui ne rend que des métadonnées et jamais un secret ; ici il
/// en réclame un, et l'agent revérifie l'origine pour son propre compte plutôt
/// que de faire confiance au tri du client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FillArgs {
    /// Origine du **cadre** qui porte le formulaire à remplir.
    pub origin: String,
    /// Identifiant complet de l'entrée, en hexadécimal minuscule.
    pub id: String,
    /// Origine du **document de premier niveau**, celle que l'utilisateur lit
    /// dans sa barre d'adresse.
    ///
    /// Sans ce champ, la règle du §6.2 point 4 de `docs/design.md` — aucun
    /// remplissage dans une iframe d'origine tierce — ne peut pas être
    /// appliquée : l'agent voit l'origine du formulaire, mais rien ne lui dit
    /// si ce formulaire est le document principal ou une iframe incrustée dans
    /// la page d'un tiers. C'est cette différence qui distingue un formulaire
    /// de connexion légitime d'un formulaire embarqué dans une page dont
    /// l'utilisateur croit à tort connaître le destinataire de ses
    /// identifiants.
    ///
    /// `#[serde(default)]` par nécessité de compatibilité : un client compilé
    /// avant ce champ ne l'émet pas. Un champ absent donne donc une chaîne
    /// vide, que [`crate::message`] ne cherche pas à interpréter — c'est
    /// l'agent qui **refuse** ce cas, plutôt que de deviner que le cadre est
    /// de premier niveau. Deviner ici reviendrait à laisser un vieux client
    /// contourner la règle en omettant simplement le champ.
    #[serde(default)]
    pub top_origin: String,
}

/// Champs de `DeleteEntry`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteArgs {
    /// Identifiant complet de l'entrée.
    pub id: String,
}

/// Champs de `ExportVault`.
///
/// # Ce que ce message fait, et ce qu'il ne fait pas
///
/// Demande à l'agent de copier le fichier coffre **chiffré**, octet pour
/// octet, vers `destination`. Aucun déchiffrement, aucune transformation :
/// c'est le fichier `.svault` tel qu'il est sur disque, pas son contenu.
/// `destination` n'est donc pas un secret — c'est un chemin de fichier sur
/// la machine de l'utilisateur, choisi par lui via une boîte de dialogue
/// native — au même titre que n'importe quel autre argument de commande de
/// ce protocole.
///
/// # Pourquoi ouvert à `Renderer`
///
/// Contrairement au mot de passe maître ou à la clé de récupération, le
/// contenu copié reste chiffré à chaque étape : `sidvault-ui` ne voit ni ne
/// transporte jamais la clé de coffre. `docs/design.md` §7.1 n'a donc rien
/// à dire sur ce message, à la différence de `Unlock` ou d'un futur
/// `ChangeMasterPassword`.
///
/// # La portée réelle de `destination`
///
/// `Terminal` et `Renderer` peuvent tous deux écrire, via ce message,
/// n'importe où sur le disque où le processus agent a le droit d'écrire —
/// borné aux octets du coffre chiffré lui-même, jamais une valeur fournie
/// par le client. C'est une capacité d'écriture délibérément large pour un
/// message qui ne transporte qu'un chemin, en échange de laquelle l'agent
/// refuse toute destination qui résoudrait à l'intérieur de sa propre racine
/// de coffre (`sidvault_agent::export::est_dans_la_racine_du_coffre`) — la
/// seule destination qu'un export n'a jamais de raison légitime de viser.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportVaultArgs {
    /// Chemin de destination absolu, choisi par l'utilisateur.
    pub destination: String,
}

/// Requête complète, une fois sa charge utile décodée.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// Poignée de main. Premier message obligatoire.
    Hello(HelloArgs),
    /// État de l'agent.
    Status,
    /// Verrouillage manuel.
    Lock,
    /// Déverrouillage.
    Unlock(UnlockArgs),
    /// Métadonnées des entrées.
    ListEntries(ListArgs),
    /// Métadonnées des keyslots.
    ListKeyslots,
    /// Révélation nominative.
    RevealSecret(RevealArgs),
    /// Code TOTP, soumis aux règles d'origine pour un client `Browser`.
    TotpCode(TotpArgs),
    /// Génération d'un mot de passe.
    GeneratePassword(GeneratePasswordArgs),
    /// Génération d'une phrase de passe.
    GeneratePassphrase(GeneratePassphraseArgs),
    /// Création d'une entrée.
    CreateEntry(EntryDraft),
    /// Modification d'une entrée.
    UpdateEntry(EntryDraft),
    /// Suppression d'une entrée.
    DeleteEntry(DeleteArgs),
    /// Demande d'apparition de la fenêtre de déverrouillage native de
    /// l'agent.
    ///
    /// **Sans champ, et ce n'est pas une simplification provisoire.** Le
    /// message ne transporte ni identifiant, ni mot de passe, ni chemin de
    /// fichier-clé, ni indication de ce qu'il faudra saisir : il demande, et
    /// c'est tout (`docs/j2a-spec.md` §5.2). C'est cette absence de charge
    /// utile qui le rend inoffensif pour un client de classe `Renderer` ou
    /// `Browser`, dans les deux sens.
    RequestUnlockWindow,
    /// Remplissage automatique d'un formulaire, soumis aux règles d'origine.
    FillCredential(FillArgs),
    /// Configuration complète d'un générateur TOTP existant.
    ///
    /// La réponse est un [`crate::response::Response::Secret`] portant
    /// `SecretField::TotpConfig` : une URI `otpauth://` complète, graine
    /// comprise. Le choix de cette forme, et pourquoi ce n'est pas une variante
    /// de réponse à part, sont expliqués à `crate::response::SecretField`.
    RevealTotpConfig(RevealTotpArgs),
    /// Copie du fichier coffre chiffré vers une destination choisie par le
    /// client.
    ExportVault(ExportVaultArgs),
    /// Activation de Windows Hello, sans champ.
    EnableHello,
    /// Désactivation de Windows Hello, sans champ.
    DisableHello,
}

fn encoder<T: Serialize>(valeur: &T) -> Result<Vec<u8>, CodecError> {
    let mut octets = Vec::new();
    ciborium::into_writer(valeur, &mut octets).map_err(|_| CodecError::Malformed)?;
    Ok(octets)
}

fn decoder<T: for<'de> Deserialize<'de>>(octets: &[u8]) -> Result<T, CodecError> {
    ciborium::from_reader(octets).map_err(|_| CodecError::Malformed)
}

impl Request {
    /// Type de cette requête.
    pub fn kind(&self) -> RequestKind {
        match self {
            Self::Hello(_) => RequestKind::Hello,
            Self::Status => RequestKind::Status,
            Self::Lock => RequestKind::Lock,
            Self::Unlock(_) => RequestKind::Unlock,
            Self::ListEntries(_) => RequestKind::ListEntries,
            Self::ListKeyslots => RequestKind::ListKeyslots,
            Self::RevealSecret(_) => RequestKind::RevealSecret,
            Self::TotpCode(_) => RequestKind::TotpCode,
            Self::GeneratePassword(_) => RequestKind::GeneratePassword,
            Self::GeneratePassphrase(_) => RequestKind::GeneratePassphrase,
            Self::CreateEntry(_) => RequestKind::CreateEntry,
            Self::UpdateEntry(_) => RequestKind::UpdateEntry,
            Self::DeleteEntry(_) => RequestKind::DeleteEntry,
            Self::RequestUnlockWindow => RequestKind::RequestUnlockWindow,
            Self::FillCredential(_) => RequestKind::FillCredential,
            Self::RevealTotpConfig(_) => RequestKind::RevealTotpConfig,
            Self::ExportVault(_) => RequestKind::ExportVault,
            Self::EnableHello => RequestKind::EnableHello,
            Self::DisableHello => RequestKind::DisableHello,
        }
    }

    /// Encode le corps de trame complet : l'enveloppe, charge utile
    /// comprise.
    pub fn encode(&self) -> Result<Vec<u8>, CodecError> {
        let payload = match self {
            Self::Hello(a) => encoder(a)?,
            Self::Unlock(a) => encoder(a)?,
            Self::ListEntries(a) => encoder(a)?,
            Self::RevealSecret(a) => encoder(a)?,
            Self::TotpCode(a) => encoder(a)?,
            Self::GeneratePassword(a) => encoder(a)?,
            Self::GeneratePassphrase(a) => encoder(a)?,
            Self::CreateEntry(a) | Self::UpdateEntry(a) => encoder(a)?,
            Self::DeleteEntry(a) => encoder(a)?,
            Self::FillCredential(a) => encoder(a)?,
            Self::RevealTotpConfig(a) => encoder(a)?,
            Self::ExportVault(a) => encoder(a)?,
            Self::Status
            | Self::Lock
            | Self::ListKeyslots
            | Self::RequestUnlockWindow
            | Self::EnableHello
            | Self::DisableHello => Vec::new(),
        };
        encoder(&RequestEnvelope {
            kind: self.kind(),
            payload,
        })
    }

    /// Décode l'enveloppe seule. **N'interprète pas** la charge utile.
    pub fn decode_envelope(corps: &[u8]) -> Result<RequestEnvelope, CodecError> {
        decoder(corps)
    }

    /// Décode la charge utile d'une requête dont le type est déjà connu et
    /// dont l'autorisation est déjà accordée.
    pub fn decode_payload(kind: RequestKind, payload: &[u8]) -> Result<Self, CodecError> {
        Ok(match kind {
            RequestKind::Hello => Self::Hello(decoder(payload)?),
            RequestKind::Status => Self::Status,
            RequestKind::Lock => Self::Lock,
            RequestKind::Unlock => Self::Unlock(decoder(payload)?),
            RequestKind::ListEntries => Self::ListEntries(decoder(payload)?),
            RequestKind::ListKeyslots => Self::ListKeyslots,
            RequestKind::RevealSecret => Self::RevealSecret(decoder(payload)?),
            RequestKind::TotpCode => Self::TotpCode(decoder(payload)?),
            RequestKind::GeneratePassword => Self::GeneratePassword(decoder(payload)?),
            RequestKind::GeneratePassphrase => Self::GeneratePassphrase(decoder(payload)?),
            RequestKind::CreateEntry => Self::CreateEntry(decoder(payload)?),
            RequestKind::UpdateEntry => Self::UpdateEntry(decoder(payload)?),
            RequestKind::DeleteEntry => Self::DeleteEntry(decoder(payload)?),
            // Sans champ : la charge utile n'est pas lue du tout, et une
            // charge utile non vide qu'un client aurait quand même joint est
            // ignorée plutôt que refusée — il n'y a rien à interpréter.
            RequestKind::RequestUnlockWindow => Self::RequestUnlockWindow,
            RequestKind::FillCredential => Self::FillCredential(decoder(payload)?),
            RequestKind::RevealTotpConfig => Self::RevealTotpConfig(decoder(payload)?),
            RequestKind::ExportVault => Self::ExportVault(decoder(payload)?),
            // Sans champ, comme `RequestUnlockWindow`.
            RequestKind::EnableHello => Self::EnableHello,
            RequestKind::DisableHello => Self::DisableHello,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn exemples() -> Vec<Request> {
        vec![
            Request::Hello(HelloArgs {
                protocol_version: crate::PROTOCOL_VERSION,
            }),
            Request::Status,
            Request::Lock,
            Request::Unlock(UnlockArgs {
                master_password: SecretText::new("mot de passe maitre".to_owned()),
                keyfile: SecretBlob::new(vec![0x11; 32]),
            }),
            Request::ListEntries(ListArgs {
                folder: Some("Finance".to_owned()),
                tag: None,
                search: Some("banque".to_owned()),
                origin: "https://banque.example".to_owned(),
            }),
            Request::ListKeyslots,
            Request::RevealSecret(RevealArgs {
                id: "0102030405060708090a0b0c0d0e0f10".to_owned(),
                field: SecretField::Password,
                reason: RevealReason::ManualFallback,
            }),
            Request::TotpCode(TotpArgs {
                id: "0102030405060708090a0b0c0d0e0f10".to_owned(),
                origin: "https://banque.example".to_owned(),
                top_origin: "https://banque.example".to_owned(),
            }),
            Request::GeneratePassword(GeneratePasswordArgs {
                length: 24,
                lowercase: true,
                uppercase: true,
                digits: true,
                symbols: true,
                exclude_ambiguous: false,
            }),
            Request::GeneratePassphrase(GeneratePassphraseArgs {
                word_count: 6,
                separator: '-',
                capitalize: false,
                append_digit: false,
            }),
            Request::CreateEntry(exemple_entree(None)),
            Request::UpdateEntry(exemple_entree(Some(
                "0102030405060708090a0b0c0d0e0f10".to_owned(),
            ))),
            Request::DeleteEntry(DeleteArgs {
                id: "0102030405060708090a0b0c0d0e0f10".to_owned(),
            }),
            Request::RequestUnlockWindow,
            Request::FillCredential(FillArgs {
                origin: "https://banque.example".to_owned(),
                id: "0102030405060708090a0b0c0d0e0f10".to_owned(),
                top_origin: "https://banque.example".to_owned(),
            }),
            Request::RevealTotpConfig(RevealTotpArgs {
                id: "0102030405060708090a0b0c0d0e0f10".to_owned(),
                reason: RevealReason::Display,
            }),
            Request::ExportVault(ExportVaultArgs {
                destination: r"D:\sauvegardes\coffre.svault".to_owned(),
            }),
            Request::EnableHello,
            Request::DisableHello,
        ]
    }

    fn exemple_entree(id: Option<String>) -> EntryDraft {
        EntryDraft {
            id,
            kind: EntryKindWire::Login,
            title: "Banque".to_owned(),
            username: Some("chris".to_owned()),
            urls: vec!["https://banque.example".to_owned()],
            folder: Some("Finance".to_owned()),
            tags: vec!["important".to_owned()],
            secret: EntrySecretDraft {
                password: Some(SecretText::new("correct-cheval-batterie-agrafe".to_owned())),
                note: None,
                totp: Some(TotpDraft {
                    secret_base32: SecretText::new("JBSWY3DPEHPK3PXP".to_owned()),
                    digits: 6,
                    period_secs: 30,
                    algorithm: "sha1".to_owned(),
                }),
            },
        }
    }

    #[test]
    fn le_catalogue_declare_dix_neuf_requetes() {
        assert_eq!(RequestKind::ALL.len(), 19);
    }

    /// `RevealTotpConfig` ne porte que l'entrée visée et le motif de la demande.
    /// Ce qu'il ne faut jamais voir apparaître ici est un sélecteur de champ ou
    /// un drapeau « sans la graine » : la graine et ses paramètres partent
    /// ensemble ou pas du tout, et le jour où un client n'aura besoin que des
    /// paramètres, c'est `EntrySummary` qui devra les porter — des métadonnées
    /// servies à toutes les classes, jamais une demi-révélation.
    #[test]
    fn la_configuration_totp_ne_se_demande_ni_par_champ_ni_a_moitie() {
        let args = RevealTotpArgs {
            id: "0102030405060708090a0b0c0d0e0f10".to_owned(),
            reason: RevealReason::Display,
        };
        let mut octets = Vec::new();
        ciborium::into_writer(&args, &mut octets).unwrap();
        let clefs: std::collections::BTreeMap<String, String> =
            ciborium::from_reader(&octets[..]).unwrap();
        assert_eq!(
            clefs.keys().cloned().collect::<Vec<_>>(),
            vec!["id".to_owned(), "reason".to_owned()],
            "champs inattendus sur RevealTotpConfig : {:?}",
            clefs.keys().collect::<Vec<_>>()
        );
    }

    /// L'ordre des variantes est la compatibilité binaire de cette énumération
    /// (voir l'en-tête du module) : les quinze premières doivent rester
    /// exactement là où elles étaient, et une nouvelle ne s'ajoute qu'en fin de
    /// liste. Ce test échoue sur toute insertion au milieu.
    #[test]
    fn les_variantes_deja_livrees_gardent_leur_place() {
        assert_eq!(RequestKind::ALL[0], RequestKind::Hello);
        assert_eq!(RequestKind::ALL[13], RequestKind::RequestUnlockWindow);
        assert_eq!(RequestKind::ALL[14], RequestKind::FillCredential);
        assert_eq!(RequestKind::ALL[15], RequestKind::RevealTotpConfig);
        assert_eq!(RequestKind::ALL[16], RequestKind::ExportVault);
    }

    /// `FillCredential` ne porte que des **faits** observables par le client :
    /// l'origine du cadre, celle du document de premier niveau, et
    /// l'identifiant demandé. Ce test échoue le jour où quelqu'un lui ajoute un
    /// champ, et celui qu'il faut surtout ne jamais voir apparaître ici est un
    /// « domaine enregistrable » ou un verdict d'origine **calculé** par le
    /// client (`docs/j2a-spec.md` §5.2) : ce serait déplacer la décision de
    /// sécurité vers le composant le plus exposé.
    ///
    /// La distinction tient à cela : une origine est ce que le navigateur
    /// rapporte, un verdict est une conclusion. L'agent accepte les premières
    /// comme des affirmations à vérifier, jamais la seconde.
    #[test]
    fn le_remplissage_ne_porte_que_des_faits_et_l_identifiant() {
        let args = FillArgs {
            origin: "https://github.com".to_owned(),
            id: "0102030405060708090a0b0c0d0e0f10".to_owned(),
            top_origin: "https://github.com".to_owned(),
        };
        let mut octets = Vec::new();
        ciborium::into_writer(&args, &mut octets).unwrap();
        let clefs: std::collections::BTreeMap<String, String> =
            ciborium::from_reader(&octets[..]).unwrap();
        assert_eq!(
            clefs.keys().cloned().collect::<Vec<_>>(),
            vec![
                "id".to_owned(),
                "origin".to_owned(),
                "top_origin".to_owned()
            ],
            "champs inattendus sur FillCredential : {:?}",
            clefs.keys().collect::<Vec<_>>()
        );
    }

    /// Un client compilé avant `top_origin` ne l'émet pas. Le décodage doit
    /// alors rendre une chaîne **vide** — jamais l'origine du cadre — pour que
    /// l'agent refuse au lieu de supposer un document de premier niveau.
    ///
    /// C'est la moitié protocolaire de la règle : omettre le champ ne doit pas
    /// devenir un moyen de contourner l'interdiction de remplir dans une iframe
    /// tierce (`docs/design.md` §6.2 point 4).
    #[test]
    fn une_origine_de_premier_niveau_omise_se_decode_vide() {
        let mut ancien = std::collections::BTreeMap::new();
        ancien.insert("origin".to_owned(), "https://github.com".to_owned());
        ancien.insert(
            "id".to_owned(),
            "0102030405060708090a0b0c0d0e0f10".to_owned(),
        );
        let mut octets = Vec::new();
        ciborium::into_writer(&ancien, &mut octets).unwrap();

        let args: FillArgs = ciborium::from_reader(&octets[..]).unwrap();
        assert_eq!(args.origin, "https://github.com");
        assert_eq!(
            args.top_origin, "",
            "un champ absent ne doit jamais être comblé par l'origine du cadre"
        );
    }

    /// `TotpCode` porte exactement les mêmes **faits** que `FillCredential`,
    /// plus l'identifiant demandé : les deux origines que le navigateur
    /// rapporte, et rien d'autre. Ce test échoue le jour où quelqu'un lui ajoute
    /// un champ, et ce qu'il faut surtout ne jamais voir apparaître ici est le
    /// même que sur `FillCredential` — un domaine enregistrable, un verdict
    /// d'origine déjà calculé, ou un drapeau « pas de page, ne vérifie rien ».
    #[test]
    fn le_code_totp_ne_porte_que_des_faits_et_l_identifiant() {
        let args = TotpArgs {
            id: "0102030405060708090a0b0c0d0e0f10".to_owned(),
            origin: "https://github.com".to_owned(),
            top_origin: "https://github.com".to_owned(),
        };
        let mut octets = Vec::new();
        ciborium::into_writer(&args, &mut octets).unwrap();
        let clefs: std::collections::BTreeMap<String, String> =
            ciborium::from_reader(&octets[..]).unwrap();
        assert_eq!(
            clefs.keys().cloned().collect::<Vec<_>>(),
            vec![
                "id".to_owned(),
                "origin".to_owned(),
                "top_origin".to_owned()
            ],
            "champs inattendus sur TotpCode : {:?}",
            clefs.keys().collect::<Vec<_>>()
        );
    }

    /// Un client compilé avant les deux origines de `TotpCode` n'émet qu'un
    /// identifiant — trois clients livrés le faisaient. Le décodage doit alors
    /// rendre deux chaînes **vides**, jamais l'une comblée par l'autre.
    ///
    /// C'est la moitié protocolaire du point 6 de `docs/design.md` §6.2 : si
    /// l'omission signifiait « même origine » ou « aucune page, donc aucun
    /// contrôle », omettre les champs serait le contournement que leur ajout
    /// existe pour fermer.
    #[test]
    fn les_origines_omises_d_un_code_totp_se_decodent_vides() {
        let mut ancien = std::collections::BTreeMap::new();
        ancien.insert(
            "id".to_owned(),
            "0102030405060708090a0b0c0d0e0f10".to_owned(),
        );
        let mut octets = Vec::new();
        ciborium::into_writer(&ancien, &mut octets).unwrap();

        let args: TotpArgs = ciborium::from_reader(&octets[..]).unwrap();
        assert_eq!(args.id, "0102030405060708090a0b0c0d0e0f10");
        assert_eq!(args.origin, "", "un champ absent n'est jamais comblé");
        assert_eq!(args.top_origin, "", "un champ absent n'est jamais comblé");

        // Et un cadre déclaré sans sommet ne comble pas le sommet : c'est
        // l'agent qui refuse, jamais le décodeur qui devine.
        let mut partiel = std::collections::BTreeMap::new();
        partiel.insert(
            "id".to_owned(),
            "0102030405060708090a0b0c0d0e0f10".to_owned(),
        );
        partiel.insert("origin".to_owned(), "https://github.com".to_owned());
        let mut octets = Vec::new();
        ciborium::into_writer(&partiel, &mut octets).unwrap();
        let args: TotpArgs = ciborium::from_reader(&octets[..]).unwrap();
        assert_eq!(args.origin, "https://github.com");
        assert_eq!(args.top_origin, "");

        // Le constructeur des classes sans page produit exactement la même
        // chose que l'omission : aucune origine, dans aucun des deux champs.
        let sans = TotpArgs::without_origin("0102030405060708090a0b0c0d0e0f10".to_owned());
        assert_eq!(sans.origin, "");
        assert_eq!(sans.top_origin, "");
    }

    /// Un client compilé avant `origin` sur `ListArgs` ne l'émet pas — c'est le
    /// cas de tous les clients livrés jusqu'ici. Le décodage doit alors rendre
    /// une chaîne **vide**, jamais interprétée comme « aucune restriction » :
    /// même leçon protocolaire que pour `TotpArgs` et `FillArgs`.
    #[test]
    fn une_origine_omise_sur_list_entries_se_decode_vide() {
        let mut octets = Vec::new();
        ciborium::into_writer(
            &ciborium::Value::Map(vec![
                (
                    ciborium::Value::Text("folder".to_owned()),
                    ciborium::Value::Null,
                ),
                (
                    ciborium::Value::Text("tag".to_owned()),
                    ciborium::Value::Null,
                ),
                (
                    ciborium::Value::Text("search".to_owned()),
                    ciborium::Value::Null,
                ),
            ]),
            &mut octets,
        )
        .unwrap();

        let args: ListArgs = ciborium::from_reader(&octets[..]).unwrap();
        assert_eq!(args.folder, None);
        assert_eq!(args.tag, None);
        assert_eq!(args.search, None);
        assert_eq!(
            args.origin, "",
            "un champ absent ne doit jamais être comblé"
        );
    }

    /// `RequestUnlockWindow` ne doit porter aucun champ : son corps encodé
    /// est une enveloppe à charge utile **vide**. Ce test échouerait le jour
    /// où quelqu'un lui ajouterait un champ — y compris un champ apparemment
    /// anodin comme un motif ou un identifiant de fenêtre — ce qui est
    /// exactement la revue qu'on veut déclencher (`docs/j2a-spec.md` §5.2).
    #[test]
    fn la_demande_de_fenetre_n_a_aucune_charge_utile() {
        let corps = Request::RequestUnlockWindow.encode().unwrap();
        let enveloppe = Request::decode_envelope(&corps).unwrap();
        assert_eq!(enveloppe.kind, RequestKind::RequestUnlockWindow);
        assert!(
            enveloppe.payload.is_empty(),
            "charge utile inattendue : {:02x?}",
            enveloppe.payload
        );
    }

    #[test]
    fn toutes_les_variantes_font_un_aller_retour() {
        for requete in exemples() {
            let kind = requete.kind();
            let corps = requete.encode().unwrap();
            let enveloppe = Request::decode_envelope(&corps).unwrap();
            assert_eq!(enveloppe.kind, kind, "type perdu pour {kind:?}");
            let relu = Request::decode_payload(enveloppe.kind, &enveloppe.payload).unwrap();
            assert_eq!(relu.kind(), kind, "variante perdue pour {kind:?}");
        }
    }

    #[test]
    fn chaque_type_de_requete_a_un_exemple() {
        let vus: Vec<RequestKind> = exemples().iter().map(|r| r.kind()).collect();
        for kind in RequestKind::ALL {
            assert!(vus.contains(&kind), "aucun exemple pour {kind:?}");
        }
    }

    #[test]
    fn l_enveloppe_se_decode_sans_interpreter_la_charge_utile() {
        let mut corps = Vec::new();
        ciborium::into_writer(
            &RequestEnvelope {
                kind: RequestKind::Unlock,
                payload: vec![0xFF, 0xFF, 0xFF],
            },
            &mut corps,
        )
        .unwrap();
        let enveloppe = Request::decode_envelope(&corps).unwrap();
        assert_eq!(enveloppe.kind, RequestKind::Unlock);
        assert!(Request::decode_payload(enveloppe.kind, &enveloppe.payload).is_err());
    }

    #[test]
    fn un_corps_arbitraire_ne_panique_jamais() {
        for octets in [
            vec![],
            vec![0x00],
            vec![0xFF; 64],
            vec![0x9F, 0x9F, 0x9F, 0x9F],
        ] {
            let _ = Request::decode_envelope(&octets);
        }
    }

    #[test]
    fn export_vault_a_sa_propre_variante_de_kind() {
        let requete = Request::ExportVault(ExportVaultArgs {
            destination: r"D:\sauvegardes\coffre.svault".to_owned(),
        });
        assert_eq!(requete.kind(), RequestKind::ExportVault);
    }

    #[test]
    fn export_vault_encode_et_decode_sa_destination() {
        let requete = Request::ExportVault(ExportVaultArgs {
            destination: r"D:\sauvegardes\coffre.svault".to_owned(),
        });
        let corps = requete.encode().expect("l'encodage doit réussir");
        let enveloppe = Request::decode_envelope(&corps).expect("le décodage doit réussir");
        assert_eq!(enveloppe.kind, RequestKind::ExportVault);
        let relue = Request::decode_payload(enveloppe.kind, &enveloppe.payload)
            .expect("le décodage de la charge utile doit réussir");
        assert_eq!(relue, requete);
    }
}
