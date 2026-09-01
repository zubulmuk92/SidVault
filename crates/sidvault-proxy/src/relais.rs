//! La boucle du relais : ce que le navigateur envoie, ce que l'agent répond.
//!
//! # Un fil qui traduit, un fil qui écoute
//!
//! Le fil principal lit un message du navigateur, le traduit, l'envoie à l'agent
//! sur la connexion de requêtes, attend la réponse et l'écrit. Une requête à la
//! fois, sans mise en attente : l'agent n'en sert pas davantage
//! (`crates/sidvault-agent/src/dispatch.rs`), et le navigateur abandonne de
//! lui-même au bout de dix secondes
//! (`extension/src/arriere-plan/transport.js`).
//!
//! Un second fil ne fait que lire la connexion de surveillance, pour transmettre
//! les événements que l'agent pousse sans qu'on les ait demandés. Pourquoi deux
//! connexions plutôt qu'une : voir l'en-tête de [`crate::agent`] — c'est un
//! blocage observé, pas une préférence.
//!
//! # L'état du relais, en entier
//!
//! La sortie standard sous un verrou, pour que deux trames ne s'entrelacent
//! jamais ; la connexion de requêtes ; un drapeau disant si la surveillance
//! vit encore. **C'est tout.** Aucune entrée, aucun identifiant, aucun mot de
//! passe : rien de ce que l'agent renvoie ne survit à l'écriture de la trame qui
//! le transporte (`docs/design.md` §3). Une requête en vol n'existe que le temps
//! d'un appel de fonction, ce qui fait de « le relais ne détient rien » une
//! propriété de la forme du code plutôt qu'une discipline.
//!
//! # Échouer de façon lisible
//!
//! Tout ce qui peut mal tourner rend à l'extension une trame
//! `{ id, ok: false, error }` qu'elle sait afficher — jamais un silence, jamais
//! un blocage, jamais une panique. Deux exceptions, et elles sont assumées :
//!
//! - une **violation de trame** sur l'entrée standard arrête le relais sans
//!   réponse. Il n'existe aucun moyen de savoir où commence le message suivant
//!   sur un flux dont on a perdu le cadrage, et deviner reviendrait à
//!   interpréter des octets choisis par le pair ;
//! - une trame **sans identifiant de corrélation** est ignorée. Aucune réponse
//!   ne pourrait l'atteindre : `transport.js` route par cet identifiant.
//!
//! Dans les deux cas, la fermeture du port est ce que l'extension observe, et
//! son transport la traduit déjà (`relais-absent` ou `relais-interrompu`).

use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use sidvault_proto::Event;
use zeroize::Zeroizing;

use crate::agent::{self, Connexion, EchecConnexion};
use crate::journal::{signaler, Diagnostic};
use crate::origine::{self, Arguments, ErreurManifeste, OriginesAutorisees, RefusOrigine};
use crate::parent;
use crate::pont::{self, codes};
use crate::trame;

/// Sortie standard partagée par les deux fils.
type Sortie = Arc<Mutex<dyn Write + Send>>;

/// Ce que le relais a établi avant de lire le premier message.
pub struct Configuration {
    /// Arguments passés par le navigateur.
    pub arguments: Arguments,
    /// Liste d'autorisation lue à côté du binaire.
    pub origines: Result<OriginesAutorisees, ErreurManifeste>,
    /// Nom du pipe de l'agent, ou `None` si le SID n'a pas pu être résolu.
    pub nom_pipe: Option<String>,
    /// Le processus parent direct est-il un navigateur connu ?
    /// (`crate::parent`). Calculé une fois par [`preparer`], jamais recalculé
    /// à chaque requête : un parent ne change pas en cours de vie du
    /// processus, et l'injecter ici — plutôt qu'un appel direct au module
    /// `parent` depuis [`verdict_appelant`] — permet aux tests de ce module
    /// de simuler les deux issues sans dépendre du parent réel du harnais de
    /// test.
    pub parent_navigateur: bool,
}

/// Pourquoi le relais s'est arrêté.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Issue {
    /// Le navigateur a fermé son écriture : arrêt normal.
    FluxTermine,
    /// Violation de trame sur l'entrée standard.
    TrameRefusee,
    /// La sortie standard n'accepte plus rien.
    SortieFermee,
}

/// Établit la configuration : liste d'autorisation, nom du pipe.
///
/// Chaque échec est signalé une fois, ici, plutôt qu'à chaque message : un
/// diagnostic répété à chaque requête noierait le seul qui compte.
pub fn preparer(arguments_bruts: &[String]) -> Configuration {
    let arguments = origine::lire_arguments(arguments_bruts);

    let origines = match repertoire_du_binaire() {
        Some(repertoire) => {
            OriginesAutorisees::depuis_fichier(&origine::chemin_manifeste(&repertoire))
        }
        // Sans chemin d'exécutable, il n'y a aucun endroit **sûr** où chercher la
        // liste : refuser est la seule direction possible.
        None => Err(ErreurManifeste::Absent),
    };
    if let Err(echec) = &origines {
        signaler(match echec {
            ErreurManifeste::Absent => Diagnostic::ManifesteAbsent,
            ErreurManifeste::Illisible => Diagnostic::ManifesteIllisible,
            ErreurManifeste::AucuneOrigine => Diagnostic::ManifesteSansOrigine,
            ErreurManifeste::OrigineInvalide => Diagnostic::ManifesteOrigineInvalide,
        });
    }

    let nom_pipe = match crate::sid::current_user_sid_string() {
        Ok(sid) => Some(crate::sid::pipe_name(&sid, &arguments.etiquette_instance)),
        Err(_) => {
            signaler(Diagnostic::SidIntrouvable);
            None
        }
    };

    Configuration {
        arguments,
        origines,
        nom_pipe,
        parent_navigateur: parent::appelant_est_un_navigateur(),
    }
}

/// Répertoire de l'exécutable courant.
///
/// C'est là, et **seulement là**, que la liste d'autorisation est cherchée : un
/// chemin qui viendrait d'un argument ou d'une variable d'environnement serait
/// sous le contrôle de qui a lancé ce processus, donc annulerait la vérification
/// (`crate::origine`).
fn repertoire_du_binaire() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()?
        .parent()
        .map(|p| p.to_path_buf())
}

/// Refus opposé à toute requête, ou `None` si le relais peut servir.
///
/// L'ordre des tests n'est pas indifférent : l'identité de l'appelant est
/// examinée **avant** l'existence d'un agent, pour qu'un appelant non autorisé
/// n'apprenne rien de l'état de la machine — et surtout pour qu'aucun pipe ne
/// soit ouvert en son nom.
fn verdict_appelant(config: &Configuration) -> Option<&'static str> {
    // Vérifié en tout premier, avant même l'origine déclarée : un attaquant
    // qui lance ce binaire directement n'a pas de parent navigateur, quelle
    // que soit l'origine qu'il prétend porter (`crate::parent`, test
    // d'intrusion de ce jalon). L'origine reste vérifiée juste après, pour
    // que les deux défenses restent indépendantes plutôt que l'une masquant
    // les diagnostics de l'autre.
    if !config.parent_navigateur {
        signaler(Diagnostic::ParentNonNavigateur);
        return Some(codes::APPELANT_REFUSE);
    }

    let origine = match &config.arguments.origine {
        Ok(origine) => origine,
        Err(refus) => {
            signaler(match refus {
                RefusOrigine::Absente => Diagnostic::OrigineAbsente,
                RefusOrigine::Plusieurs => Diagnostic::OriginePlusieurs,
            });
            return Some(codes::APPELANT_REFUSE);
        }
    };
    let Ok(permises) = &config.origines else {
        // Le diagnostic a déjà été signalé par `preparer`.
        return Some(codes::APPELANT_REFUSE);
    };
    if !permises.autorise(origine) {
        signaler(Diagnostic::OrigineNonAutorisee);
        return Some(codes::APPELANT_REFUSE);
    }
    if config.nom_pipe.is_none() {
        return Some(codes::AGENT_ABSENT);
    }
    None
}

/// Connexions ouvertes à l'agent.
struct Session {
    requetes: Connexion,
    /// Faux dès que le fil de surveillance s'est arrêté. Sa seule utilité est
    /// de faire rouvrir la surveillance à la requête suivante.
    surveillance_vivante: Arc<AtomicBool>,
}

/// Prend un verrou sans jamais paniquer.
///
/// `panic = "abort"` en profil `release` fait de toute panique la mort du
/// processus : un verrou empoisonné — par une panique dans l'autre fil — ne doit
/// pas emporter le relais avec lui. La donnée protégée est un flux de sortie,
/// dont l'état ne porte aucune conséquence de sécurité.
fn verrou<T: ?Sized>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|empoisonne| empoisonne.into_inner())
}

/// Écrit une trame sur la sortie standard.
fn ecrire_trame(sortie: &Sortie, octets: &[u8]) -> Result<(), trame::ErreurTrame> {
    let mut verrouillee = verrou(sortie);
    trame::ecrire_message(&mut *verrouillee, octets)
}

/// Écrit une trame d'échec, dernier recours de tout le reste.
fn ecrire_echec(sortie: &Sortie, id: u64, code: &str) -> Result<(), trame::ErreurTrame> {
    ecrire_trame(sortie, &pont::json_de_l_erreur(id, code))
}

/// Écrit une réponse, en la remplaçant par un échec si elle ne passe pas.
///
/// Une réponse trop grande n'est pas une erreur de l'agent : un coffre de
/// plusieurs milliers d'entrées produit une liste de métadonnées qui dépasse ce
/// qu'un message de native messaging transporte. Le relais le dit plutôt que de
/// tronquer, ce qui donnerait à l'extension une liste silencieusement
/// incomplète.
fn ecrire_reponse(sortie: &Sortie, id: u64, octets: &[u8]) -> Result<(), trame::ErreurTrame> {
    match ecrire_trame(sortie, octets) {
        Err(trame::ErreurTrame::ReponseTropGrande) => {
            signaler(Diagnostic::ReponseTropGrande);
            ecrire_echec(sortie, id, codes::REPONSE_TROP_GRANDE)
        }
        autre => autre,
    }
}

/// Transmet un événement poussé par l'agent.
fn transmettre_evenement(sortie: &Sortie, evenement: &Event) {
    match pont::json_de_l_evenement(evenement) {
        Ok(json) => {
            if ecrire_trame(sortie, &json).is_err() {
                signaler(Diagnostic::SortieFermee);
            }
        }
        Err(_) => signaler(Diagnostic::ReponseIllisible),
    }
}

/// Fil de surveillance : une connexion qui ne fait que lire des événements.
fn boucle_de_surveillance(mut connexion: Connexion, sortie: Sortie, vivante: Arc<AtomicBool>) {
    while let Ok(evenement) = connexion.lire_evenement() {
        transmettre_evenement(&sortie, &evenement);
    }
    vivante.store(false, Ordering::SeqCst);
}

/// Ouvre les deux connexions à l'agent et lance le fil de surveillance.
fn ouvrir_session(nom_pipe: &str, sortie: &Sortie) -> Result<Session, &'static str> {
    let requetes = agent::connecter(nom_pipe).map_err(|echec| {
        signaler(match echec {
            EchecConnexion::AucunAgent => Diagnostic::AgentInjoignable,
            EchecConnexion::Refuse => Diagnostic::AgentRefuse,
            EchecConnexion::VersionDifferente => Diagnostic::VersionProtocoleDifferente,
            EchecConnexion::Transport => Diagnostic::AgentInterrompu,
        });
        match echec {
            EchecConnexion::VersionDifferente => codes::VERSION_PROTOCOLE,
            EchecConnexion::Refuse => codes::AGENT_REFUSE,
            EchecConnexion::AucunAgent | EchecConnexion::Transport => codes::AGENT_ABSENT,
        }
    })?;

    let surveillance_vivante = Arc::new(AtomicBool::new(false));
    // La surveillance est un **confort**, pas une condition de service : si
    // cette seconde connexion échoue là où la première a réussi, le relais sert
    // quand même les requêtes. Ce qui est perdu se dit précisément : un
    // verrouillage venu d'ailleurs n'atteint plus la fenêtre de l'extension
    // toute seule, et elle ne le découvre qu'à sa prochaine question. Refuser
    // tout service pour cela couperait le remplissage sans rien protéger.
    match agent::connecter(nom_pipe) {
        Ok(surveillance) => {
            surveillance_vivante.store(true, Ordering::SeqCst);
            let sortie_du_fil = Arc::clone(sortie);
            let drapeau = Arc::clone(&surveillance_vivante);
            // Fil détaché : une lecture bloquante sur un pipe nommé ne
            // s'interrompt pas de l'extérieur, et ce processus meurt avec le
            // navigateur de toute façon.
            let lancement = std::thread::Builder::new()
                .name("sidvault-proxy-evenements".to_owned())
                .spawn(move || boucle_de_surveillance(surveillance, sortie_du_fil, drapeau));
            if lancement.is_err() {
                surveillance_vivante.store(false, Ordering::SeqCst);
                signaler(Diagnostic::SurveillanceIndisponible);
            }
        }
        Err(_) => signaler(Diagnostic::SurveillanceIndisponible),
    }

    Ok(Session {
        requetes,
        surveillance_vivante,
    })
}

/// Sert le navigateur jusqu'à ce qu'il ferme son écriture.
pub fn servir<E: Read>(mut entree: E, sortie: Sortie, config: Configuration) -> Issue {
    // Établi une fois : un appelant refusé le reste pour toute la durée du
    // processus, et aucun pipe n'est ouvert en son nom.
    let refus_permanent = verdict_appelant(&config);
    let mut session: Option<Session> = None;

    loop {
        let message = match trame::lire_message(&mut entree) {
            Ok(Some(message)) => message,
            Ok(None) => return Issue::FluxTermine,
            Err(_) => {
                signaler(Diagnostic::TrameEntranteRefusee);
                return Issue::TrameRefusee;
            }
        };

        if let Err(issue) = traiter(&message, &sortie, &config, refus_permanent, &mut session) {
            return issue;
        }
    }
}

/// Traite un message. `Err(_)` met fin au relais.
fn traiter(
    message: &Zeroizing<Vec<u8>>,
    sortie: &Sortie,
    config: &Configuration,
    refus_permanent: Option<&'static str>,
    session: &mut Option<Session>,
) -> Result<(), Issue> {
    // Un corps qui n'est pas du texte ne peut pas porter d'identifiant : rien à
    // qui répondre. Le cadrage reste connu, donc le relais continue.
    let Ok(texte) = trame::texte_du_message(message) else {
        signaler(Diagnostic::TrameEntranteIncorrelable);
        return Ok(());
    };
    let Ok(requete) = pont::requete_du_json(texte) else {
        signaler(Diagnostic::TrameEntranteIncorrelable);
        return Ok(());
    };
    let id = requete.id;

    let repondre = |code: &str| -> Result<(), Issue> {
        ecrire_echec(sortie, id, code).map_err(|_| Issue::SortieFermee)
    };

    // Une version de pont différente n'est pas quelque chose qu'on devine.
    if let Some(annoncee) = requete.pont {
        if annoncee != pont::VERSION_PONT {
            return repondre(codes::PONT_INCOMPATIBLE);
        }
    }

    if let Some(code) = refus_permanent {
        return repondre(code);
    }

    let Some(kind) = requete.kind.as_deref() else {
        return repondre(codes::MESSAGE_INCONNU);
    };
    let requete_agent = match pont::requete_agent(kind, requete.args) {
        Ok(requete_agent) => requete_agent,
        Err(code) => return repondre(code),
    };

    let Some(nom_pipe) = &config.nom_pipe else {
        return repondre(codes::AGENT_ABSENT);
    };
    // Une connexion dont la surveillance est morte a probablement perdu son
    // agent : on la rouvre plutôt que de servir à moitié. Un agent redémarré
    // entre deux requêtes est un cas ordinaire, pas une anomalie.
    if session
        .as_ref()
        .is_some_and(|ouverte| !ouverte.surveillance_vivante.load(Ordering::SeqCst))
    {
        *session = None;
    }
    if session.is_none() {
        match ouvrir_session(nom_pipe, sortie) {
            Ok(ouverte) => *session = Some(ouverte),
            Err(code) => return repondre(code),
        }
    }
    let Some(ouverte) = session.as_mut() else {
        return repondre(codes::AGENT_ABSENT);
    };

    // Les événements croisés sur la connexion de requêtes sont ignorés : la
    // surveillance transmet les mêmes.
    let reponse = match ouverte.requetes.demander(&requete_agent, |_| {}) {
        Ok(reponse) => reponse,
        Err(_) => {
            // La connexion est morte en cours de requête. On la lâche : la
            // requête suivante en rouvrira une, et celle-ci reçoit un échec
            // plutôt que d'attendre le délai de garde du navigateur.
            *session = None;
            signaler(Diagnostic::AgentInterrompu);
            return repondre(codes::AGENT_ABSENT);
        }
    };

    match pont::json_de_la_reponse(id, &reponse) {
        // Le tampon rendu peut porter un mot de passe ; il s'efface à la fin de
        // cette portée, l'écriture faite.
        Ok(json) => ecrire_reponse(sortie, id, &json).map_err(|_| Issue::SortieFermee),
        Err(code) => {
            signaler(Diagnostic::ReponseIllisible);
            repondre(code)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Sortie inspectable après coup : le relais écrit dans un tampon partagé.
    #[derive(Clone)]
    struct Collecteur(Arc<Mutex<Vec<u8>>>);

    impl Write for Collecteur {
        fn write(&mut self, octets: &[u8]) -> std::io::Result<usize> {
            verrou(&self.0).extend_from_slice(octets);
            Ok(octets.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Découpe une suite de trames de native messaging en valeurs JSON.
    fn trames(octets: &[u8]) -> Vec<serde_json::Value> {
        let mut source = octets;
        let mut lues = Vec::new();
        while let Some(message) = trame::lire_message(&mut source).unwrap() {
            lues.push(serde_json::from_slice(&message).unwrap());
        }
        lues
    }

    fn message(corps: &str) -> Vec<u8> {
        let mut octets = (corps.len() as u32).to_le_bytes().to_vec();
        octets.extend_from_slice(corps.as_bytes());
        octets
    }

    /// Nom de pipe que personne n'ouvrira : si le relais tentait une connexion
    /// pour un message qu'il aurait dû refuser avant, la réponse le dirait.
    const PIPE_MORT: &str = r"\\.\pipe\sidvault-jamais-ouvert-par-personne";

    /// Configuration d'un appelant refusé : aucune liste d'autorisation.
    fn config_sans_manifeste(origine: Option<&str>) -> Configuration {
        let arguments = match origine {
            Some(o) => origine::lire_arguments(&[o.to_owned()]),
            None => origine::lire_arguments(&[]),
        };
        Configuration {
            arguments,
            origines: Err(ErreurManifeste::Absent),
            nom_pipe: Some(PIPE_MORT.to_owned()),
            // Ces tests visent le comportement de l'origine et du pipe, pas
            // celui du parent : un parent navigateur simulé garde chaque test
            // concentré sur ce qu'il nomme. Le refus par parent a son propre
            // test dédié, ci-dessous.
            parent_navigateur: true,
        }
    }

    /// Configuration d'un appelant autorisé, contre un agent absent.
    fn config_autorisee() -> (tempfile::TempDir, Configuration) {
        let dossier = tempfile::tempdir().unwrap();
        let chemin = origine::chemin_manifeste(dossier.path());
        std::fs::write(
            &chemin,
            r#"{"allowed_origins":["chrome-extension://abcdefghijklmnopabcdefghijklmnop/"]}"#,
        )
        .unwrap();
        let config = Configuration {
            arguments: origine::lire_arguments(&[
                "chrome-extension://abcdefghijklmnopabcdefghijklmnop/".to_owned(),
            ]),
            origines: OriginesAutorisees::depuis_fichier(&chemin),
            nom_pipe: Some(PIPE_MORT.to_owned()),
            parent_navigateur: true,
        };
        (dossier, config)
    }

    fn servir_sur(entree: &[u8], config: Configuration) -> (Issue, Vec<serde_json::Value>) {
        let tampon = Arc::new(Mutex::new(Vec::new()));
        let collecteur = Collecteur(Arc::clone(&tampon));
        let sortie: Sortie = Arc::new(Mutex::new(collecteur));
        let issue = servir(entree, sortie, config);
        let lues = trames(&verrou(&tampon));
        (issue, lues)
    }

    #[test]
    fn un_appelant_sans_origine_est_refuse_a_chaque_requete_sans_ouvrir_de_pipe() {
        let mut entree = message(r#"{"pont":1,"id":1,"kind":"Status","args":{}}"#);
        entree.extend_from_slice(&message(
            r#"{"pont":1,"id":2,"kind":"ListEntries","args":{"folder":null,"tag":null,"search":null}}"#,
        ));
        let (issue, trames) = servir_sur(&entree, config_sans_manifeste(None));
        assert_eq!(issue, Issue::FluxTermine);
        assert_eq!(trames.len(), 2);
        for (rang, trame) in trames.iter().enumerate() {
            assert_eq!(trame["ok"], false);
            assert_eq!(trame["error"], codes::APPELANT_REFUSE);
            assert_eq!(trame["id"], rang as u64 + 1);
        }
    }

    #[test]
    fn un_parent_qui_n_est_pas_un_navigateur_est_refuse_meme_avec_une_origine_valide() {
        // Le test d'intrusion de ce jalon a exploité exactement ce cas :
        // origine bien formée, manifeste bien renseigné, mais processus lancé
        // directement plutôt que par un navigateur connu (`crate::parent`).
        let (_dossier, mut config) = config_autorisee();
        config.parent_navigateur = false;
        let entree = message(r#"{"pont":1,"id":1,"kind":"Status","args":{}}"#);
        let (_, trames) = servir_sur(&entree, config);
        assert_eq!(trames[0]["error"], codes::APPELANT_REFUSE);
    }

    #[test]
    fn un_manifeste_absent_refuse_meme_une_origine_bien_formee() {
        let entree = message(r#"{"pont":1,"id":9,"kind":"Status","args":{}}"#);
        let (_, trames) = servir_sur(
            &entree,
            config_sans_manifeste(Some("chrome-extension://abcdefghijklmnopabcdefghijklmnop/")),
        );
        assert_eq!(trames[0]["error"], codes::APPELANT_REFUSE);
    }

    #[test]
    fn une_longueur_annoncee_absurde_arrete_le_relais_sans_reponse() {
        // Le préfixe annonce 4 Gio et le flux ne contient que ces quatre octets :
        // le relais s'arrête, et n'a rien écrit.
        let entree = u32::MAX.to_le_bytes().to_vec();
        let (issue, trames) = servir_sur(&entree, config_sans_manifeste(None));
        assert_eq!(issue, Issue::TrameRefusee);
        assert!(trames.is_empty(), "aucune réponse ne doit sortir");
    }

    #[test]
    fn un_prefixe_tronque_arrete_le_relais_sans_reponse() {
        let (issue, trames) = servir_sur(&[0x10, 0x00], config_sans_manifeste(None));
        assert_eq!(issue, Issue::TrameRefusee);
        assert!(trames.is_empty());
    }

    #[test]
    fn un_flux_vide_est_un_arret_normal() {
        let (issue, trames) = servir_sur(&[], config_sans_manifeste(None));
        assert_eq!(issue, Issue::FluxTermine);
        assert!(trames.is_empty());
    }

    #[test]
    fn une_trame_incorrelable_est_ignoree_et_ne_casse_pas_le_cadrage() {
        // Trois messages : un non-JSON, un JSON sans identifiant, puis un
        // valide. Le cadrage étant intact, le troisième doit être servi.
        let mut entree = message("pas du json");
        entree.extend_from_slice(&message(r#"{"kind":"Status"}"#));
        entree.extend_from_slice(&message(r#"{"pont":1,"id":42,"kind":"Status","args":{}}"#));
        let (issue, trames) = servir_sur(&entree, config_sans_manifeste(None));
        assert_eq!(issue, Issue::FluxTermine);
        assert_eq!(trames.len(), 1, "seule la trame corrélable reçoit réponse");
        assert_eq!(trames[0]["id"], 42);
    }

    #[test]
    fn une_version_de_pont_inconnue_est_refusee_avant_tout_le_reste() {
        let entree = message(r#"{"pont":2,"id":5,"kind":"Status","args":{}}"#);
        let (_, trames) = servir_sur(&entree, config_sans_manifeste(None));
        assert_eq!(trames[0]["error"], codes::PONT_INCOMPATIBLE);
    }

    /// Un appelant autorisé, mais aucun agent : la réponse doit nommer l'agent,
    /// jamais dire que le relais n'est pas installé — il l'est, il répond.
    #[test]
    fn sans_agent_le_refus_nomme_l_agent() {
        let (_dossier, config) = config_autorisee();
        let entree = message(r#"{"pont":1,"id":3,"kind":"Status","args":{}}"#);
        let (issue, trames) = servir_sur(&entree, config);
        assert_eq!(issue, Issue::FluxTermine);
        assert_eq!(trames[0]["ok"], false);
        assert_eq!(trames[0]["error"], codes::AGENT_ABSENT);
        assert_eq!(trames[0]["id"], 3);
    }

    #[test]
    fn un_message_hors_de_la_liste_est_refuse_avant_toute_connexion() {
        let (_dossier, config) = config_autorisee();
        let mut entree = message(r#"{"pont":1,"id":1,"kind":"RevealSecret","args":{"id":"01"}}"#);
        entree.extend_from_slice(&message(
            r#"{"pont":1,"id":2,"kind":"OpenDesktopWindow","args":{}}"#,
        ));
        let (_, trames) = servir_sur(&entree, config);
        // `message-inconnu` et non `agent-absent` : le refus précède toute
        // tentative de connexion, ce que le nom de pipe mort rend visible.
        assert_eq!(trames[0]["error"], codes::MESSAGE_INCONNU);
        assert_eq!(trames[1]["error"], codes::MESSAGE_INCONNU);
    }

    #[test]
    fn une_charge_utile_qui_ne_correspond_pas_est_refusee_avant_toute_connexion() {
        let (_dossier, config) = config_autorisee();
        let entree = message(r#"{"pont":1,"id":1,"kind":"FillCredential","args":{"origin":42}}"#);
        let (_, trames) = servir_sur(&entree, config);
        assert_eq!(trames[0]["error"], codes::TRAME_MALFORMEE);
    }
}
