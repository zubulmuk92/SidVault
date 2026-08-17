//! Catalogue des requêtes.
//!
//! **Ensemble réduit pour cette ossature (« spine »).** `docs/j2a-spec.md`
//! §5.2 catalogue vingt et un messages ; cette crate n'en implémente que
//! treize — ceux que demande la mission de ce jalon. Les huit messages
//! différés (`RequestUnlockWindow`, `CreateVault`, `ConfirmVaultCreation`,
//! `CopyToClipboard`, `AddKeyslot`, `RemoveKeyslot`, `ChangeMasterPassword`,
//! `RenewRecoveryKey`) sont listés dans le rapport de ce jalon, avec la
//! raison de chaque report. Aucun d'eux n'a de trace ici : ni variante
//! d'énumération, ni champ, ni branche de correspondance — ils entreront
//! avec leurs propres types le jour où un jalon les prendra.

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
}

impl RequestKind {
    /// Les treize requêtes de cette ossature, pour les tests exhaustifs.
    pub const ALL: [RequestKind; 13] = [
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListArgs {
    /// Filtre sur le dossier.
    pub folder: Option<String>,
    /// Filtre sur une étiquette.
    pub tag: Option<String>,
    /// Recherche libre sur le titre, le nom d'utilisateur et les URLs.
    pub search: Option<String>,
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpArgs {
    /// Identifiant complet de l'entrée.
    pub id: String,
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

/// Champs de `DeleteEntry`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteArgs {
    /// Identifiant complet de l'entrée.
    pub id: String,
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
    /// Code TOTP.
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
            Self::Status | Self::Lock | Self::ListKeyslots => Vec::new(),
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
            }),
            Request::ListKeyslots,
            Request::RevealSecret(RevealArgs {
                id: "0102030405060708090a0b0c0d0e0f10".to_owned(),
                field: SecretField::Password,
                reason: RevealReason::ManualFallback,
            }),
            Request::TotpCode(TotpArgs {
                id: "0102030405060708090a0b0c0d0e0f10".to_owned(),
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
    fn le_catalogue_declare_treize_requetes() {
        assert_eq!(RequestKind::ALL.len(), 13);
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
}
