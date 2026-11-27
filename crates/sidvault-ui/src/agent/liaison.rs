//! Les gestes de l'interface exprimés en messages du protocole.
//!
//! Une méthode par chose que la fenêtre a besoin de faire, et rien d'autre : ce
//! module ne décide jamais d'une autorisation, il traduit. **L'agent reste seul
//! juge** (`docs/design.md` §5.1, §6.1) ; la fenêtre n'est pas la frontière de
//! confiance et ne met en cache ni décision, ni secret.
//!
//! Ce que ce module ne fait jamais : ouvrir le fichier coffre, déchiffrer quoi
//! que ce soit, calculer un code TOTP, lire un fichier-clé, ou porter un mot de
//! passe maître. Les trois derniers points ne sont pas des simplifications
//! d'aujourd'hui : ils sont interdits à un client de classe `Renderer`
//! (`docs/design.md` §7.1), et le seul message du protocole qui les
//! transporterait — `Unlock` — est refusé à cette classe par la table
//! d'autorisation (`sidvault_proto::policy`). Il n'est donc pas seulement absent
//! de ce fichier : l'envoyer ne servirait à rien.
//!
//! # Reconnexion
//!
//! La connexion est établie à la première requête et reprise si elle casse. Un
//! agent redémarré, une session verrouillée, une mise à jour des binaires : dans
//! tous ces cas la fenêtre doit pouvoir se reprendre sans que l'utilisateur la
//! relance. Aucune scrutation périodique n'est faite pour autant — la reconnexion
//! n'a lieu qu'au moment où quelque chose est demandé.

use zeroize::Zeroizing;

use sidvault_proto::message::{
    DeleteArgs, EntryDraft, ExportVaultArgs, GeneratePassphraseArgs, GeneratePasswordArgs,
    ListArgs, RevealArgs, RevealReason, TotpArgs,
};
use sidvault_proto::response::{EntrySummary, KeyslotSummary, SecretField, StatusInfo, TotpAnswer};
use sidvault_proto::{ErrorKind, Request, Response};

use crate::agent::client::AgentClient;
use crate::errors::UiError;

/// Ce que l'agent répond quand on lui demande d'afficher sa propre fenêtre de
/// déverrouillage.
///
/// Voir [`Liaison::demander_la_fenetre_de_deverrouillage`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnlockWindowRequest {
    /// Le coffre est ouvert : la saisie a abouti, ou il l'était déjà.
    Unlocked,
    /// La fenêtre native s'est refermée sans déverrouiller — annulation, ou
    /// expiration de son propre délai. L'agent ne dit pas lequel des deux, et
    /// cette fenêtre n'a pas à le supposer.
    StillLocked,
    /// L'agent joignable ne connaît pas ce message : il est plus ancien que
    /// cette fenêtre. Il reste le terminal.
    NotInProtocol,
    /// Refus ou échec pour une autre raison, déjà traduite.
    Refused(UiError),
}

/// Connexion de requêtes vers l'agent, rétablie à la demande.
pub struct Liaison {
    nom_pipe: String,
    client: Option<AgentClient>,
}

impl Liaison {
    /// Nouvelle liaison, pas encore connectée.
    pub fn new(nom_pipe: String) -> Self {
        Self {
            nom_pipe,
            client: None,
        }
    }

    /// Nom du pipe visé.
    pub fn pipe_name(&self) -> &str {
        &self.nom_pipe
    }

    /// Version du binaire de l'agent, si une connexion est établie.
    pub fn agent_version(&self) -> Option<&str> {
        self.client.as_ref().map(AgentClient::agent_version)
    }

    /// Connexion courante, établie si besoin.
    fn client(&mut self) -> Result<&mut AgentClient, UiError> {
        if self.client.is_none() {
            self.client =
                Some(AgentClient::connect(&self.nom_pipe).map_err(UiError::from_handshake)?);
        }
        // `expect` sur une valeur que la ligne précédente vient de poser : la
        // seule autre issue est le `?` ci-dessus.
        Ok(self
            .client
            .as_mut()
            .expect("la connexion vient d'être établie"))
    }

    /// Envoie une requête et rend la réponse.
    ///
    /// Un échec de transport **oublie la connexion** pour que la requête
    /// suivante en ouvre une neuve : sans cela, un agent redémarré rendrait la
    /// fenêtre inutilisable jusqu'à son propre redémarrage.
    fn appeler(&mut self, requete: Request) -> Result<Response, UiError> {
        let resultat = self.client()?.call(&requete);
        match resultat {
            Ok(reponse) => {
                // Deux erreurs métier sont suivies, côté agent, de la fermeture
                // de la connexion (`docs/j2a-spec.md` §5.1 point 4). La garder
                // ferait échouer la requête suivante sans raison lisible.
                if matches!(
                    reponse,
                    Response::Error(ErrorKind::MalformedFrame)
                        | Response::Error(ErrorKind::ProtocolVersionMismatch)
                ) {
                    self.client = None;
                }
                Ok(reponse)
            }
            Err(erreur) => {
                self.client = None;
                Err(UiError::from_io(&erreur))
            }
        }
    }

    /// Traduit une réponse d'échec, ou une réponse inattendue, en erreur.
    fn refus(reponse: Response, message: &'static str) -> UiError {
        match reponse {
            Response::Error(erreur) => UiError::Coffre(erreur),
            _ => UiError::ReponseInattendue(message),
        }
    }

    /// État courant de l'agent.
    pub fn status(&mut self) -> Result<StatusInfo, UiError> {
        match self.appeler(Request::Status)? {
            Response::Status(info) => Ok(info),
            autre => Err(Self::refus(autre, "Status")),
        }
    }

    /// Verrouillage manuel.
    ///
    /// Autorisé à toutes les classes (`sidvault_proto::policy`) : refermer le
    /// coffre est une opération qui ne divulgue rien, et l'interdire à cette
    /// fenêtre priverait son propriétaire du geste le plus utile qu'elle offre.
    pub fn lock(&mut self) -> Result<(), UiError> {
        match self.appeler(Request::Lock)? {
            Response::Ok => Ok(()),
            autre => Err(Self::refus(autre, "Lock")),
        }
    }

    /// Métadonnées de toutes les entrées.
    ///
    /// **Jamais un secret** : `ListEntries` n'en porte aucun par construction du
    /// type de réponse (`docs/design.md` §5.1). Aucun filtre n'est demandé à
    /// l'agent ; la recherche a lieu sur ces métadonnées (`crate::filtre`).
    pub fn list_entries(&mut self) -> Result<Vec<EntrySummary>, UiError> {
        let requete = Request::ListEntries(ListArgs {
            folder: None,
            tag: None,
            search: None,
            // `sidvault-ui` linke un moteur de rendu web mais n'a pas de page
            // dont elle pourrait honnêtement déclarer l'origine : classe
            // `Renderer`, jamais `Browser` (`docs/j2a-spec.md` §5.2).
            origin: String::new(),
        });
        match self.appeler(requete)? {
            Response::Entries(entrees) => Ok(entrees),
            autre => Err(Self::refus(autre, "ListEntries")),
        }
    }

    /// Métadonnées de tous les keyslots — dont ceux de type `Machine`, qui
    /// donnent la liste des machines enrôlées (`docs/design.md` §11).
    ///
    /// **Jamais un secret** : `KeyslotSummary` ne porte ni le sel, ni la clé
    /// enveloppée, ni aucun matériau cryptographique — voir sa
    /// documentation dans `sidvault_proto::response`.
    pub fn list_keyslots(&mut self) -> Result<Vec<KeyslotSummary>, UiError> {
        match self.appeler(Request::ListKeyslots)? {
            Response::Keyslots(slots) => Ok(slots),
            autre => Err(Self::refus(autre, "ListKeyslots")),
        }
    }

    /// Active ou désactive Windows Hello. Aucun secret dans aucun sens :
    /// l'agent tire, scelle et inscrit lui-même le secret. L'activation attend
    /// le geste de l'utilisateur dans l'invite du système.
    pub fn basculer_hello(&mut self, activer: bool) -> Result<(), UiError> {
        let (requete, nom) = if activer {
            (Request::EnableHello, "EnableHello")
        } else {
            (Request::DisableHello, "DisableHello")
        };
        match self.appeler(requete)? {
            Response::Ok => Ok(()),
            autre => Err(Self::refus(autre, nom)),
        }
    }

    /// Copie le fichier coffre chiffré vers `destination`, choisie par
    /// l'utilisateur via une boîte de dialogue native.
    ///
    /// **Jamais un secret en transit** : le fichier copié reste chiffré à
    /// chaque étape, et cette méthode ne lit ni ne transporte son contenu —
    /// c'est l'agent qui lit le fichier et écrit la copie
    /// (`crates/sidvault-agent/src/actor.rs::handle_export_vault`).
    pub fn export_vault(&mut self, destination: &str) -> Result<(), UiError> {
        let requete = Request::ExportVault(ExportVaultArgs {
            destination: destination.to_owned(),
        });
        match self.appeler(requete)? {
            Response::Ok => Ok(()),
            autre => Err(Self::refus(autre, "ExportVault")),
        }
    }

    /// Révèle nominativement un champ secret.
    ///
    /// `Ok(None)` signifie « ce champ est absent de cette entrée ». L'agent
    /// répond `EntryNotFound` dans ce cas comme lorsque l'entrée elle-même
    /// n'existe pas ; les deux ne se distinguent pas sur le fil. Ce n'est pas
    /// ambigu ici : l'identifiant vient d'un `ListEntries` immédiatement
    /// antérieur.
    pub fn reveal(
        &mut self,
        id: &str,
        field: SecretField,
        reason: RevealReason,
    ) -> Result<Option<Zeroizing<String>>, UiError> {
        let requete = Request::RevealSecret(RevealArgs {
            id: id.to_owned(),
            field,
            reason,
        });
        match self.appeler(requete)? {
            Response::Secret(secret) => Ok(Some(Zeroizing::new(secret.value.expose().to_owned()))),
            Response::Error(ErrorKind::EntryNotFound) => Ok(None),
            autre => Err(Self::refus(autre, "RevealSecret")),
        }
    }

    /// Code TOTP courant d'une entrée, calculé par l'agent.
    ///
    /// La graine ne sort pas de l'agent pour cet usage (`docs/design.md` §6.6) :
    /// c'est lui qui calcule, la fenêtre qui affiche. `Ok(None)` si l'entrée ne
    /// porte pas de générateur.
    ///
    /// **Sans origine, et ce n'est pas un oubli.** Depuis que `TotpCode` porte
    /// les deux origines exigées par `docs/design.md` §6.2 point 6, l'agent les
    /// impose à la classe `Browser` et les **interdit** aux classes `Terminal` et
    /// `Renderer` (`docs/j2a-spec.md` §5.2). Que cette fenêtre linke un moteur de
    /// rendu web ne lui donne aucune origine à déclarer : elle affiche le coffre
    /// à son propriétaire, pas la page d'un site, et une origine écrite ici lui
    /// vaudrait un refus — ce qui est le comportement voulu.
    pub fn totp(&mut self, id: &str) -> Result<Option<TotpAnswer>, UiError> {
        let requete = Request::TotpCode(TotpArgs::without_origin(id.to_owned()));
        match self.appeler(requete)? {
            Response::Totp(reponse) => Ok(Some(reponse)),
            Response::Error(ErrorKind::EntryNotFound) => Ok(None),
            autre => Err(Self::refus(autre, "TotpCode")),
        }
    }

    /// Mot de passe aléatoire produit par l'agent.
    ///
    /// La génération passe par l'agent bien qu'elle n'ait besoin d'aucune donnée
    /// du coffre : l'alphabet, la liste EFF et l'échantillonnage sans biais
    /// vivent en un seul endroit du système, dont l'entropie réelle ne peut donc
    /// pas dériver d'un client à l'autre (`docs/j2a-spec.md` §6.2). Une fenêtre
    /// qui tirerait ses propres mots de passe avec le générateur de son moteur
    /// JavaScript n'offrirait aucune de ces garanties.
    pub fn generate_password(
        &mut self,
        args: GeneratePasswordArgs,
    ) -> Result<Zeroizing<String>, UiError> {
        self.valeur_generee(Request::GeneratePassword(args))
    }

    /// Phrase de passe produite par l'agent, pour la même raison.
    pub fn generate_passphrase(
        &mut self,
        args: GeneratePassphraseArgs,
    ) -> Result<Zeroizing<String>, UiError> {
        self.valeur_generee(Request::GeneratePassphrase(args))
    }

    fn valeur_generee(&mut self, requete: Request) -> Result<Zeroizing<String>, UiError> {
        match self.appeler(requete)? {
            Response::Generated(valeur) => Ok(Zeroizing::new(valeur.expose().to_owned())),
            autre => Err(Self::refus(autre, "Generate")),
        }
    }

    /// Crée une entrée. L'identifiant est tiré par l'agent, jamais par nous.
    pub fn create_entry(&mut self, draft: EntryDraft) -> Result<String, UiError> {
        self.entree_enregistree(Request::CreateEntry(draft))
    }

    /// Remplace le contenu d'une entrée existante.
    pub fn update_entry(&mut self, draft: EntryDraft) -> Result<String, UiError> {
        self.entree_enregistree(Request::UpdateEntry(draft))
    }

    fn entree_enregistree(&mut self, requete: Request) -> Result<String, UiError> {
        match self.appeler(requete)? {
            Response::EntrySaved { id } => Ok(id),
            autre => Err(Self::refus(autre, "EntrySaved")),
        }
    }

    /// Supprime une entrée.
    pub fn delete_entry(&mut self, id: &str) -> Result<(), UiError> {
        let requete = Request::DeleteEntry(DeleteArgs { id: id.to_owned() });
        match self.appeler(requete)? {
            Response::Ok => Ok(()),
            autre => Err(Self::refus(autre, "DeleteEntry")),
        }
    }

    // ------------------------------------------------------------------------
    // LA SEULE VOIE DE DÉVERROUILLAGE OUVERTE À CETTE FENÊTRE
    //
    // Ce que ce message est : une demande faite à l'agent de faire apparaître
    // **sa propre** fenêtre native de déverrouillage (`docs/design.md` §7.1). Il
    // ne porte aucun secret, dans aucun sens, et son acceptation comme son refus
    // n'apprennent rien à un moteur de rendu web compromis. Le mot de passe
    // maître est saisi dans une fenêtre qui appartient à l'agent et ne quitte
    // jamais son processus.
    //
    // Ce que ce message n'est pas, et ne deviendra jamais : un transport de mot
    // de passe maître, de fichier-clé ou de clé de récupération. Si quelqu'un
    // envisage un jour d'ajouter un champ de saisie à *cette* fenêtre pour
    // « simplement transmettre la valeur », c'est exactement ce que le §7.1
    // interdit — le secret traverserait WebView2 et toute l'architecture
    // perdrait son objet. Ce n'est pas une méthode qu'il faudrait ajouter ici.
    //
    // Cet appel **attend un geste humain** : l'agent ne répond qu'une fois sa
    // fenêtre refermée. C'est la seule requête du catalogue dont le temps de
    // réponse dépend de l'utilisateur, et c'est pourquoi elle ne passe pas par
    // l'acteur côté agent (`crates/sidvault-agent/src/dispatch.rs`). Côté
    // fenêtre, la conséquence est que le verrou de la liaison reste pris pendant
    // ce temps : c'est sans effet, un coffre fermé n'ayant rien d'autre à
    // montrer.
    // ------------------------------------------------------------------------

    /// Demande à l'agent d'afficher **sa propre** fenêtre de déverrouillage.
    ///
    /// N'échoue jamais en `Result` : chaque issue est une information que
    /// l'écran d'accueil doit savoir raconter, y compris « votre agent est plus
    /// ancien que cette fenêtre ».
    pub fn demander_la_fenetre_de_deverrouillage(&mut self) -> UnlockWindowRequest {
        match self.appeler(Request::RequestUnlockWindow) {
            Ok(Response::Unlocked) => UnlockWindowRequest::Unlocked,
            // L'agent ne distingue pas l'annulation de l'expiration du délai, et
            // c'est délibéré de sa part : cela apprendrait à un moteur de rendu
            // web quelque chose sur le comportement de l'utilisateur devant une
            // surface qui ne lui appartient pas.
            Ok(Response::Error(ErrorKind::VaultLocked)) => UnlockWindowRequest::StillLocked,
            // Un agent antérieur à ce message ne décode pas son type : il répond
            // « trame malformée » puis ferme. Ce n'est pas une panne de cette
            // fenêtre, et le dire ainsi évite d'envoyer son propriétaire chercher
            // un défaut inexistant.
            Ok(Response::Error(ErrorKind::MalformedFrame)) => UnlockWindowRequest::NotInProtocol,
            Ok(autre) => UnlockWindowRequest::Refused(Self::refus(autre, "RequestUnlockWindow")),
            Err(erreur) => UnlockWindowRequest::Refused(erreur),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// La demande d'affichage de la fenêtre native ne porte **aucun champ** :
    /// c'est ce qui la rend inoffensive et c'est toute la raison de son
    /// existence (`docs/design.md` §7.1).
    #[test]
    fn la_demande_de_deverrouillage_ne_transporte_rien() {
        use sidvault_proto::message::RequestKind;

        let corps = Request::RequestUnlockWindow
            .encode()
            .expect("l'encodage doit réussir");
        let enveloppe = Request::decode_envelope(&corps).expect("le décodage doit réussir");
        assert_eq!(enveloppe.kind, RequestKind::RequestUnlockWindow);
        assert!(
            enveloppe.payload.is_empty(),
            "un champ dans cette requête serait un secret en transit"
        );
    }

    /// Sans agent, la demande n'est pas une panne mais une information : la
    /// fenêtre doit pouvoir la raconter, jamais paniquer dessus.
    #[test]
    fn une_demande_sans_agent_est_un_refus_raconte() {
        let mut liaison =
            Liaison::new(r"\\.\pipe\sidvault-aucun-agent-ne-porte-ce-nom-9f2b7c1e".to_owned());
        match liaison.demander_la_fenetre_de_deverrouillage() {
            UnlockWindowRequest::Refused(erreur) => {
                assert_eq!(erreur, UiError::AgentAbsent);
            }
            autre => panic!("issue inattendue : {autre:?}"),
        }
    }

    /// Le message qui porterait le mot de passe maître est refusé à la classe
    /// de cette fenêtre, et ce module n'a d'ailleurs aucune méthode pour
    /// l'envoyer.
    ///
    /// Ce test ne vérifie pas le code de ce fichier — il vérifie l'hypothèse
    /// sur laquelle tout ce fichier est bâti (`docs/design.md` §5.2 point 3,
    /// §7.1). Si elle cessait d'être vraie, ce n'est pas une méthode qu'il
    /// faudrait ajouter ici : c'est l'architecture qu'il faudrait rediscuter.
    #[test]
    fn le_deverrouillage_est_refuse_a_la_classe_de_cette_fenetre() {
        use sidvault_proto::message::RequestKind;
        use sidvault_proto::policy;
        use sidvault_proto::TrustClass;

        assert!(!policy::is_allowed(
            RequestKind::Unlock,
            TrustClass::Renderer
        ));
        assert!(policy::is_terminal_only(RequestKind::Unlock));
        // Ce dont la fenêtre a besoin, en revanche, lui est ouvert.
        for kind in [
            RequestKind::Status,
            RequestKind::Lock,
            RequestKind::ListEntries,
            RequestKind::RevealSecret,
            RequestKind::TotpCode,
            RequestKind::GeneratePassword,
            RequestKind::GeneratePassphrase,
            RequestKind::CreateEntry,
            RequestKind::UpdateEntry,
            RequestKind::DeleteEntry,
            RequestKind::ListKeyslots,
            RequestKind::ExportVault,
        ] {
            assert!(
                policy::is_allowed(kind, TrustClass::Renderer),
                "{kind:?} devrait être ouvert à cette fenêtre"
            );
        }
    }

    /// Une liaison neuve ne se connecte pas d'elle-même : ouvrir un pipe est un
    /// effet, et il n'a lieu qu'à la première requête.
    #[test]
    fn une_liaison_neuve_n_ouvre_rien() {
        let liaison = Liaison::new(r"\\.\pipe\sidvault-inexistant".to_owned());
        assert!(liaison.agent_version().is_none());
        assert_eq!(liaison.pipe_name(), r"\\.\pipe\sidvault-inexistant");
    }

    /// Un pipe qui n'existe pas produit « aucun agent », pas une erreur de
    /// transport : c'est la distinction sur laquelle l'écran d'accueil s'appuie
    /// pour dire quoi faire.
    #[test]
    fn un_pipe_inexistant_se_lit_comme_une_absence_d_agent() {
        let mut liaison =
            Liaison::new(r"\\.\pipe\sidvault-aucun-agent-ne-porte-ce-nom-9f2b7c1e".to_owned());
        let erreur = liaison.status().unwrap_err();
        assert_eq!(erreur, UiError::AgentAbsent, "{}", erreur.message());
        assert!(erreur.ramene_a_l_accueil());
    }

    /// Sans agent, l'export comme la liste des machines sont des refus
    /// racontés, pas des paniques — même exigence que les autres méthodes de
    /// ce fichier.
    #[test]
    fn sans_agent_l_export_et_les_machines_sont_des_refus_racontes() {
        let mut liaison =
            Liaison::new(r"\\.\pipe\sidvault-aucun-agent-ne-porte-ce-nom-9f2b7c1e".to_owned());
        assert_eq!(
            liaison.export_vault(r"D:\copie.svault").unwrap_err(),
            UiError::AgentAbsent
        );
        assert_eq!(liaison.list_keyslots().unwrap_err(), UiError::AgentAbsent);
    }

    /// Après un échec, la liaison n'a pas gardé de connexion à moitié ouverte :
    /// la requête suivante en tente une neuve plutôt que d'échouer sur un tube
    /// mort.
    #[test]
    fn un_echec_ne_laisse_pas_de_connexion_derriere_lui() {
        let mut liaison =
            Liaison::new(r"\\.\pipe\sidvault-aucun-agent-ne-porte-ce-nom-9f2b7c1e".to_owned());
        assert!(liaison.status().is_err());
        assert!(liaison.agent_version().is_none());
        assert!(liaison.status().is_err());
    }
}
