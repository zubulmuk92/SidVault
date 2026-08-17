//! Les opérations du CLI exprimées en messages du protocole.
//!
//! Une méthode par geste que les commandes ont besoin de faire, et rien
//! d'autre : ce module ne lit aucun terminal, n'affiche rien, et ne décide
//! jamais d'un mode. Il traduit — dans un sens les intentions du CLI en
//! requêtes, dans l'autre les réponses de l'agent en **exactement les mêmes
//! types que le mode direct produit** (`crate::commands::list::EntrySummary`,
//! `crate::commands::show::ShownEntry`), pour que l'affichage soit le même
//! code des deux côtés.
//!
//! Ce que cette session ne fait jamais : ouvrir le fichier coffre, déchiffrer
//! quoi que ce soit, ou calculer un code TOTP. Le seul fichier qu'elle lit est
//! le fichier-clé, pour son propre compte, sur un chemin que l'agent ne voit
//! jamais — aucun message du protocole ne porte de chemin de fichier entrant
//! (`docs/design.md` §7.1, `docs/j2a-spec.md` §1).

use zeroize::Zeroizing;

use sidvault_core::model::{TotpAlgorithm, TotpConfig};
use sidvault_proto::message::{
    DeleteArgs, EntryDraft, EntrySecretDraft, GeneratePassphraseArgs, GeneratePasswordArgs,
    ListArgs, RevealArgs, RevealReason, TotpArgs, TotpDraft, UnlockArgs,
};
use sidvault_proto::response::{EntryKindWire, EntrySummary as EntrySummaryWire, SecretField};
use sidvault_proto::{ErrorKind, Request, Response, SecretBlob, SecretText, VaultState};

use crate::agent::client::AgentClient;
use crate::commands::list::EntrySummary;
use crate::commands::show::{ShownEntry, TotpDisplay};
use crate::entry_input::{self, EntryFields};
use crate::errors::CliError;
use crate::keyfile;
use crate::paths::VaultPaths;

/// Nombre de chiffres d'un générateur TOTP reconstruit faute de mieux.
const TOTP_DIGITS_PAR_DEFAUT: u8 = 6;
/// Pas d'un générateur TOTP reconstruit faute de mieux, en secondes.
const TOTP_PERIODE_PAR_DEFAUT: u32 = 30;
/// Fonction de condensation d'un générateur TOTP reconstruit faute de mieux.
const TOTP_ALGORITHME_PAR_DEFAUT: &str = "sha1";

/// Session ouverte avec l'agent : une connexion vérifiée, poignée de main
/// faite.
pub struct AgentSession {
    client: AgentClient,
}

impl AgentSession {
    /// Enveloppe une connexion déjà établie.
    pub fn new(client: AgentClient) -> Self {
        Self { client }
    }

    /// Version du binaire de l'agent, pour l'annonce de mode.
    pub fn agent_version(&self) -> &str {
        self.client.agent_version()
    }

    fn appeler(&mut self, requete: Request) -> Result<Response, CliError> {
        self.client
            .call(&requete)
            .map_err(|e| CliError::AgentTransport(e.to_string()))
    }

    /// État courant de la machine à états de l'agent.
    pub fn state(&mut self) -> Result<VaultState, CliError> {
        match self.appeler(Request::Status)? {
            Response::Status(info) => Ok(info.state),
            Response::Error(e) => Err(CliError::from_agent_error(e)),
            _ => Err(CliError::AgentUnexpectedResponse("Status")),
        }
    }

    /// S'assure que l'agent détient un coffre déverrouillé.
    ///
    /// C'est **tout le bénéfice** du mode agent : si l'agent est déjà
    /// déverrouillé, rien n'est demandé à l'utilisateur. S'il est verrouillé,
    /// le mot de passe maître est lu par `lire_mot_de_passe` — une invite
    /// masquée dans le terminal, seule provenance autorisée
    /// (`docs/j2a-spec.md` §6.1) — le fichier-clé est lu sur le disque par ce
    /// processus, et les deux partent dans un unique `Unlock`. La classe
    /// `Terminal` de `sidvault.exe` est précisément la capacité qui l'autorise
    /// (`docs/design.md` §7.1).
    ///
    /// Renvoie `true` si un déverrouillage a réellement eu lieu, pour que
    /// l'appelant puisse le dire à l'utilisateur.
    pub fn ensure_unlocked(
        &mut self,
        paths: &VaultPaths,
        lire_mot_de_passe: impl FnOnce() -> Result<Zeroizing<String>, CliError>,
    ) -> Result<bool, CliError> {
        match self.state()? {
            VaultState::Unlocked => return Ok(false),
            VaultState::NoVault => return Err(CliError::AgentNoVault),
            VaultState::Locked | VaultState::SessionLocked => {}
        }

        let mot_de_passe = lire_mot_de_passe()?;
        let octets_cle = keyfile::read(paths.keyfile())?;

        let requete = Request::Unlock(UnlockArgs {
            master_password: SecretText::new((*mot_de_passe).clone()),
            keyfile: SecretBlob::new(octets_cle),
        });
        // Le tampon de saisie est effacé dès la trame émise
        // (`docs/j2a-spec.md` §6.1) : `Zeroizing` s'en charge à cette
        // libération explicite, sans attendre la fin de la fonction.
        drop(mot_de_passe);

        match self.appeler(requete)? {
            Response::Unlocked => Ok(true),
            Response::Error(e) => Err(CliError::from_agent_error(e)),
            _ => Err(CliError::AgentUnexpectedResponse("Unlock")),
        }
    }

    /// Métadonnées de toutes les entrées, telles que l'agent les projette.
    /// **Jamais un secret** : `ListEntries` n'en porte aucun par construction
    /// du type de réponse (`docs/design.md` §5.1).
    pub fn list_entries(&mut self) -> Result<Vec<EntrySummaryWire>, CliError> {
        let requete = Request::ListEntries(ListArgs {
            folder: None,
            tag: None,
            search: None,
        });
        match self.appeler(requete)? {
            Response::Entries(entrees) => Ok(entrees),
            Response::Error(e) => Err(CliError::from_agent_error(e)),
            _ => Err(CliError::AgentUnexpectedResponse("ListEntries")),
        }
    }

    /// Révèle nominativement un champ secret.
    ///
    /// `Ok(None)` signifie « ce champ est absent de cette entrée ». L'agent
    /// répond `EntryNotFound` dans ce cas comme lorsque l'entrée elle-même
    /// n'existe pas (`crates/sidvault-agent/src/actor.rs`) ; les deux ne se
    /// distinguent pas sur le fil. Ce n'est pas ambigu ici : l'identifiant
    /// vient d'un `ListEntries` que nous venons de faire, donc l'entrée
    /// existe, donc c'est le champ qui manque.
    pub fn reveal(
        &mut self,
        id: &str,
        champ: SecretField,
        raison: RevealReason,
    ) -> Result<Option<Zeroizing<String>>, CliError> {
        let requete = Request::RevealSecret(RevealArgs {
            id: id.to_owned(),
            field: champ,
            reason: raison,
        });
        match self.appeler(requete)? {
            Response::Secret(secret) => Ok(Some(Zeroizing::new(secret.value.expose().to_owned()))),
            Response::Error(ErrorKind::EntryNotFound) => Ok(None),
            Response::Error(e) => Err(CliError::from_agent_error(e)),
            _ => Err(CliError::AgentUnexpectedResponse("RevealSecret")),
        }
    }

    /// Code TOTP courant d'une entrée. `Ok(None)` si elle ne porte pas de
    /// générateur — même indistinction que [`AgentSession::reveal`], levée par
    /// la même raison.
    pub fn totp_code(&mut self, id: &str) -> Result<Option<(String, u32)>, CliError> {
        let requete = Request::TotpCode(TotpArgs { id: id.to_owned() });
        match self.appeler(requete)? {
            Response::Totp(reponse) => Ok(Some((reponse.code, reponse.seconds_remaining))),
            Response::Error(ErrorKind::EntryNotFound) => Ok(None),
            Response::Error(e) => Err(CliError::from_agent_error(e)),
            _ => Err(CliError::AgentUnexpectedResponse("TotpCode")),
        }
    }

    /// Mot de passe aléatoire produit par l'agent.
    ///
    /// La génération passe par l'agent bien qu'elle n'ait besoin d'aucune
    /// donnée du coffre : l'alphabet, la liste EFF et l'échantillonnage sans
    /// biais vivent en un seul endroit du système, dont l'entropie réelle ne
    /// peut donc pas dériver d'un client à l'autre (`docs/j2a-spec.md` §6.2).
    /// Elle fonctionne coffre verrouillé, et ne provoque donc aucune invite.
    pub fn generate_password(&mut self, longueur: usize) -> Result<Zeroizing<String>, CliError> {
        let requete = Request::GeneratePassword(GeneratePasswordArgs {
            length: u32::try_from(longueur).map_err(|_| CliError::InvalidGeneratorParams)?,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: false,
        });
        self.valeur_generee(requete)
    }

    /// Phrase de passe produite par l'agent. Même raison qu'au-dessus.
    pub fn generate_passphrase(&mut self, nb_mots: usize) -> Result<Zeroizing<String>, CliError> {
        let requete = Request::GeneratePassphrase(GeneratePassphraseArgs {
            word_count: u32::try_from(nb_mots).map_err(|_| CliError::InvalidGeneratorParams)?,
            separator: SEPARATEUR_PHRASE_DE_PASSE,
            capitalize: false,
            append_digit: false,
        });
        self.valeur_generee(requete)
    }

    fn valeur_generee(&mut self, requete: Request) -> Result<Zeroizing<String>, CliError> {
        match self.appeler(requete)? {
            Response::Generated(valeur) => Ok(Zeroizing::new(valeur.expose().to_owned())),
            Response::Error(e) => Err(CliError::from_agent_error(e)),
            _ => Err(CliError::AgentUnexpectedResponse("Generate")),
        }
    }

    /// Crée une entrée. L'identifiant est tiré par l'agent, jamais par nous.
    pub fn create_entry(&mut self, champs: EntryFields) -> Result<String, CliError> {
        let brouillon = draft_depuis_champs(None, champs)?;
        self.entree_enregistree(Request::CreateEntry(brouillon))
    }

    /// Remplace le contenu d'une entrée existante.
    ///
    /// `totp` est passé tel quel plutôt que dérivé de `champs.totp_secret` :
    /// la politique d'édition — une saisie vide conserve l'existant — est
    /// affaire de la couche interactive, pas de ce module.
    pub fn update_entry(
        &mut self,
        id: &str,
        champs: EntryFields,
        totp: Option<TotpDraft>,
    ) -> Result<String, CliError> {
        let mut brouillon = draft_depuis_champs(Some(id.to_owned()), champs)?;
        brouillon.secret.totp = totp;
        self.entree_enregistree(Request::UpdateEntry(brouillon))
    }

    fn entree_enregistree(&mut self, requete: Request) -> Result<String, CliError> {
        match self.appeler(requete)? {
            Response::EntrySaved { id } => Ok(id),
            Response::Error(e) => Err(CliError::from_agent_error(e)),
            _ => Err(CliError::AgentUnexpectedResponse("EntrySaved")),
        }
    }

    /// Supprime une entrée.
    pub fn delete_entry(&mut self, id: &str) -> Result<(), CliError> {
        let requete = Request::DeleteEntry(DeleteArgs { id: id.to_owned() });
        match self.appeler(requete)? {
            Response::Ok => Ok(()),
            Response::Error(e) => Err(CliError::from_agent_error(e)),
            _ => Err(CliError::AgentUnexpectedResponse("DeleteEntry")),
        }
    }

    /// Assemble le contenu d'une entrée pour l'affichage, à l'identique de ce
    /// que `crate::commands::show::show` produit en mode direct : mêmes
    /// champs, même type, donc même code d'affichage ensuite.
    ///
    /// Le code TOTP est demandé à l'agent (`TotpCode`), jamais calculé ici :
    /// la graine ne sort pas de l'agent pour cet usage.
    pub fn show_entry(&mut self, entree: &EntrySummaryWire) -> Result<ShownEntry, CliError> {
        let mot_de_passe = self.reveal(&entree.id, SecretField::Password, RevealReason::Display)?;
        let note = self.reveal(&entree.id, SecretField::Note, RevealReason::Display)?;
        let totp = if entree.has_totp {
            self.totp_code(&entree.id)?
                .map(|(code, seconds_remaining)| TotpDisplay {
                    code,
                    seconds_remaining,
                })
        } else {
            None
        };

        Ok(ShownEntry {
            title: entree.title.clone(),
            username: entree.username.clone(),
            urls: entree.urls.clone(),
            note: note.map(|n| (*n).clone()),
            password: mot_de_passe.map(|m| (*m).clone()),
            totp,
        })
    }
}

/// Séparateur des phrases de passe demandées à l'agent.
///
/// `sidvault-core` utilise `.` par défaut (`PassphrasePolicy::default`), et
/// c'est ce que le mode direct produit ; le protocole, lui, exige un
/// séparateur explicite. La même valeur est donc écrite ici pour que les deux
/// modes rendent la même chose.
const SEPARATEUR_PHRASE_DE_PASSE: char = '.';

/// Projette les métadonnées du fil vers la ligne de liste du mode direct.
pub fn resume_pour_affichage(entrees: &[EntrySummaryWire]) -> Vec<EntrySummary> {
    entrees
        .iter()
        .map(|e| EntrySummary {
            id: e.id.clone(),
            title: e.title.clone(),
            username: e.username.clone(),
            folder: e.folder.clone(),
        })
        .collect()
}

/// Construit le brouillon d'entrée envoyé à l'agent depuis les champs saisis.
///
/// Le secret TOTP est analysé **ici**, avant d'atteindre le pipe, par le même
/// analyseur que le mode direct (`crate::entry_input::parse_totp_field`) : le
/// protocole ne transporte pas une saisie brute mais une graine Base32 et ses
/// paramètres, et une saisie invalide doit être signalée à l'utilisateur dans
/// les termes du CLI plutôt que renvoyée par l'agent comme un paramètre de
/// génération invalide. C'est de l'analyse de saisie, jamais de la
/// cryptographie : rien du coffre n'est déchiffré pour cela.
fn draft_depuis_champs(id: Option<String>, champs: EntryFields) -> Result<EntryDraft, CliError> {
    let titre = champs.title.trim();
    if titre.is_empty() {
        return Err(CliError::EmptyTitle);
    }

    let totp = match non_vide(&champs.totp_secret) {
        None => None,
        Some(brut) => Some(totp_draft_depuis_config(&entry_input::parse_totp_field(
            &brut,
        )?)),
    };

    Ok(EntryDraft {
        id,
        kind: EntryKindWire::Login,
        title: titre.to_owned(),
        username: non_vide(&champs.username),
        urls: non_vide(&champs.url).into_iter().collect(),
        folder: None,
        tags: Vec::new(),
        secret: EntrySecretDraft {
            password: Some(SecretText::new(champs.password)),
            note: non_vide(&champs.note).map(SecretText::new),
            totp,
        },
    })
}

fn non_vide(s: &str) -> Option<String> {
    let t = s.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_owned())
    }
}

fn totp_draft_depuis_config(config: &TotpConfig) -> TotpDraft {
    TotpDraft {
        secret_base32: SecretText::new(data_encoding::BASE32_NOPAD.encode(&config.secret)),
        digits: config.digits,
        period_secs: config.period_secs,
        algorithm: match config.algorithm {
            TotpAlgorithm::Sha1 => "sha1",
            TotpAlgorithm::Sha256 => "sha256",
            TotpAlgorithm::Sha512 => "sha512",
        }
        .to_owned(),
    }
}

/// Reconstruit un générateur TOTP à conserver tel quel lors d'une édition,
/// à partir de la seule graine que l'agent sait rendre.
///
/// **Ce que cette fonction perd, et pourquoi elle le dit.** `RevealSecret`
/// avec `TotpSeed` ne rend que la graine en Base32 ; le nombre de chiffres, le
/// pas et la fonction de condensation ne sont portés par aucun message de
/// cette ossature du protocole — `EntrySummary` n'expose qu'un booléen
/// `has_totp`. Une entrée conservée par ce chemin repart donc avec les
/// paramètres standard, ce qui change réellement le générateur d'une entrée
/// qui n'en utilisait pas (import d'une URI `otpauth://` à huit chiffres, ou à
/// pas de soixante secondes). L'appelant doit le dire à l'utilisateur : c'est
/// une dégradation, et `docs/design.md` en interdit la version silencieuse.
pub fn totp_draft_conserve(graine_base32: &str) -> TotpDraft {
    TotpDraft {
        secret_base32: SecretText::new(graine_base32.to_owned()),
        digits: TOTP_DIGITS_PAR_DEFAUT,
        period_secs: TOTP_PERIODE_PAR_DEFAUT,
        algorithm: TOTP_ALGORITHME_PAR_DEFAUT.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn champs() -> EntryFields {
        EntryFields {
            title: "  Banque  ".to_owned(),
            username: "  chris ".to_owned(),
            url: "https://banque.example".to_owned(),
            password: "correct-cheval".to_owned(),
            note: "   ".to_owned(),
            totp_secret: String::new(),
        }
    }

    #[test]
    fn le_brouillon_reprend_les_champs_en_supprimant_les_espaces() {
        let brouillon = draft_depuis_champs(None, champs()).unwrap();
        assert_eq!(brouillon.title, "Banque");
        assert_eq!(brouillon.username.as_deref(), Some("chris"));
        assert_eq!(brouillon.urls, vec!["https://banque.example".to_owned()]);
        assert!(brouillon.secret.note.is_none(), "une note vide reste vide");
        assert!(brouillon.secret.totp.is_none());
        assert!(brouillon.id.is_none(), "l'agent tire l'identifiant");
    }

    #[test]
    fn un_titre_vide_est_refuse_avant_le_pipe() {
        let mut sans_titre = champs();
        sans_titre.title = "   ".to_owned();
        assert!(matches!(
            draft_depuis_champs(None, sans_titre),
            Err(CliError::EmptyTitle)
        ));
    }

    #[test]
    fn une_uri_otpauth_conserve_ses_parametres_dans_le_brouillon() {
        let mut avec_totp = champs();
        avec_totp.totp_secret =
            "otpauth://totp/Exemple?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=60"
                .to_owned();
        let brouillon = draft_depuis_champs(None, avec_totp).unwrap();
        let totp = brouillon.secret.totp.expect("un générateur attendu");
        assert_eq!(totp.digits, 8);
        assert_eq!(totp.period_secs, 60);
        assert_eq!(totp.algorithm, "sha1");
        assert_eq!(
            totp.secret_base32.expose(),
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        );
    }

    #[test]
    fn un_secret_totp_illisible_est_refuse_avant_le_pipe() {
        let mut mauvais = champs();
        mauvais.totp_secret = "!!! pas du base32 !!!".to_owned();
        assert!(matches!(
            draft_depuis_champs(None, mauvais),
            Err(CliError::InvalidTotpSecret)
        ));
    }

    #[test]
    fn un_generateur_conserve_repart_avec_les_parametres_standard() {
        let conserve = totp_draft_conserve("GEZDGNBVGY3TQOJQ");
        assert_eq!(conserve.digits, TOTP_DIGITS_PAR_DEFAUT);
        assert_eq!(conserve.period_secs, TOTP_PERIODE_PAR_DEFAUT);
        assert_eq!(conserve.algorithm, TOTP_ALGORITHME_PAR_DEFAUT);
        assert_eq!(conserve.secret_base32.expose(), "GEZDGNBVGY3TQOJQ");
    }

    #[test]
    fn le_resume_pour_affichage_ne_porte_aucun_secret() {
        let entrees = vec![EntrySummaryWire {
            id: "0102030405060708090a0b0c0d0e0f10".to_owned(),
            kind: EntryKindWire::Login,
            title: "Banque".to_owned(),
            username: Some("chris".to_owned()),
            urls: vec![],
            folder: Some("Finance".to_owned()),
            tags: vec![],
            created_at: 0,
            updated_at: 0,
            has_totp: true,
        }];
        let resume = resume_pour_affichage(&entrees);
        assert_eq!(resume.len(), 1);
        assert_eq!(resume[0].id.len(), 32, "identifiant hexadécimal complet");
        assert_eq!(resume[0].title, "Banque");
        assert_eq!(resume[0].username.as_deref(), Some("chris"));
        assert_eq!(resume[0].folder.as_deref(), Some("Finance"));
    }
}
