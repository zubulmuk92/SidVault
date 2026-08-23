//! Le pont : vocabulaire JSON de l'extension, traduit vers le protocole du
//! pipe et retour.
//!
//! La forme du pont est définie du côté de l'extension, en un seul endroit
//! (`extension/src/commun/protocole.js`, `docs/extension.md` §3) :
//!
//! ```text
//! → { "pont": 1, "id": 7, "kind": "ListEntries", "args": { … } }
//! ← { "id": 7, "ok": true,  "kind": "Entries", "entries": [ … ] }
//! ← { "id": 7, "ok": false, "error": "VaultLocked" }
//! ← { "event": "StateChanged", "state": "Locked" }        (sans « id »)
//! ```
//!
//! Ce module est donc écrit **contre** ce fichier-là, et le comportement qu'il
//! reproduit est celui du faux agent de développement
//! (`extension/src/arriere-plan/transport-factice.js`), qui est la seule
//! description exécutable du contrat.
//!
//! # Une liste fermée de messages relayables
//!
//! Six messages passent, et pas un de plus — c'est le compte que vérifie
//! `les_six_messages_relayables_se_traduisent`. Ce n'est pas une commodité : la
//! classe `Browser` n'a le droit ni de `RevealSecret`, ni de `Unlock`, ni de
//! `DeleteEntry` (`sidvault_proto::policy`), et un relais qui transmettrait
//! ces demandes se contenterait de faire dire non à l'agent — tout en offrant
//! à qui l'aurait lancé un moyen de sonder le protocole. Le faux agent refuse
//! déjà `RevealSecret` par `message-inconnu` ; ce module fait exactement
//! pareil, pour tout ce qui n'est pas dans sa liste.
//!
//! # Aucune erreur de `serde_json` n'est propagée
//!
//! Le texte d'une erreur de désérialisation cite volontiers la valeur fautive.
//! Les `args` d'un `CreateEntry` portent un mot de passe. Toutes les erreurs
//! de ce module sont donc des **codes constants**, et l'erreur d'origine est
//! écartée sans être ni journalisée ni formatée.

use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use zeroize::Zeroizing;

use sidvault_proto::message::{EntryDraft, FillArgs, ListArgs, TotpArgs};
use sidvault_proto::response::{EntrySummary, ErrorKind, RevealedSecret, StatusInfo, TotpAnswer};
use sidvault_proto::{Event, Request, Response};

/// Version de la couche JSON, telle que l'extension l'annonce dans `pont`.
/// Indépendante de `sidvault_proto::PROTOCOL_VERSION`, qui est celle du pipe.
pub const VERSION_PONT: u64 = 1;

/// Codes d'échec rendus à l'extension.
///
/// Les quatre derniers sont **connus de l'extension** et traduits par elle en
/// français (`ECHECS` et la table des `ErrorKind` de
/// `extension/src/commun/protocole.js`).
///
/// Les cinq premiers n'y sont **pas encore** : l'extension les rend par sa
/// phrase générique, ce qui est légible mais imprécis, et le rapport du jalon
/// demande leur ajout à cette table. Ils existent parce que le vocabulaire de
/// l'extension confond aujourd'hui deux choses distinctes — « le relais n'est
/// pas installé » et « le relais est là mais l'agent, non » — et qu'employer
/// `relais-absent` pour la seconde afficherait à l'utilisateur une phrase
/// fausse, lui disant d'installer ce qui est déjà installé.
pub mod codes {
    /// L'origine appelante est absente ou hors de la liste d'autorisation.
    /// **Le relais n'a alors ouvert aucun pipe.**
    pub const APPELANT_REFUSE: &str = "appelant-refuse";
    /// Aucun agent n'écoute sur le pipe, ou il ne répond plus.
    pub const AGENT_ABSENT: &str = "agent-absent";
    /// Un agent écoute mais a fermé la connexion sans répondre : c'est ce que
    /// produit un rejet à la vérification du binaire client
    /// (`docs/j2a-spec.md` §4.2) — relais hors de la racine de confiance de
    /// l'agent, ou empreinte inconnue de son manifeste.
    pub const AGENT_REFUSE: &str = "agent-refuse";
    /// La requête annonce une version de pont que ce relais ne parle pas.
    pub const PONT_INCOMPATIBLE: &str = "pont-incompatible";
    /// La réponse dépasse ce que le native messaging accepte de transporter.
    pub const REPONSE_TROP_GRANDE: &str = "reponse-trop-grande";

    /// `ECHECS.messageInconnu` : ce message n'est pas relayable.
    pub const MESSAGE_INCONNU: &str = "message-inconnu";
    /// `ECHECS.reponseIllisible` : l'agent a répondu une variante que le pont
    /// ne sait pas exprimer.
    pub const REPONSE_ILLISIBLE: &str = "reponse-illisible";
    /// `ErrorKind::MalformedFrame` : les `args` ne correspondent pas au
    /// message annoncé.
    pub const TRAME_MALFORMEE: &str = "MalformedFrame";
    /// `ErrorKind::ProtocolVersionMismatch` : l'agent parle une autre version
    /// du protocole du pipe.
    pub const VERSION_PROTOCOLE: &str = "ProtocolVersionMismatch";
}

/// Requête telle qu'elle arrive du navigateur.
///
/// `args` reste **brut** : la charge utile n'est décodée qu'une fois le
/// message reconnu, et elle est décodée depuis le tampon d'origine — celui qui
/// s'efface — sans passer par une représentation intermédiaire que ce crate ne
/// saurait plus effacer.
#[derive(Debug, Deserialize)]
pub struct RequeteDuPont<'a> {
    /// Version du pont annoncée par l'extension.
    #[serde(default)]
    pub pont: Option<u64>,
    /// Identifiant de corrélation choisi par l'extension.
    pub id: u64,
    /// Nom du message.
    #[serde(default)]
    pub kind: Option<String>,
    /// Champs propres au message, encore sous leur forme textuelle.
    #[serde(borrow, default)]
    pub args: Option<&'a RawValue>,
}

/// Pourquoi une trame entrante n'a pas pu être lue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErreurLecture {
    /// Le texte n'est pas du JSON.
    PasDuJson,
    /// Du JSON, mais sans identifiant de corrélation utilisable. Une telle
    /// trame est **incorrélable** : aucune réponse ne pourrait l'atteindre,
    /// puisque l'extension route ses réponses par cet identifiant.
    SansIdentifiant,
}

/// Lit une trame entrante.
///
/// Le double essai n'est pas une redondance : il distingue « ce n'est pas du
/// JSON » de « c'est du JSON, mais pas une requête », qui ne se corrigent pas
/// de la même façon. Il n'a lieu que sur le chemin d'échec.
pub fn requete_du_json(texte: &str) -> Result<RequeteDuPont<'_>, ErreurLecture> {
    match serde_json::from_str::<RequeteDuPont>(texte) {
        Ok(requete) => Ok(requete),
        Err(_) => {
            // L'erreur est écartée : voir l'en-tête de ce module.
            if serde_json::from_str::<&RawValue>(texte).is_ok() {
                Err(ErreurLecture::SansIdentifiant)
            } else {
                Err(ErreurLecture::PasDuJson)
            }
        }
    }
}

/// Décode une charge utile depuis son texte JSON.
fn champs<T: for<'de> Deserialize<'de>>(brut: Option<&RawValue>) -> Result<T, &'static str> {
    let texte = brut.map(RawValue::get).unwrap_or("null");
    // L'erreur est écartée sans être formatée : elle citerait la valeur
    // fautive, et cette valeur peut être un mot de passe.
    serde_json::from_str(texte).map_err(|_| codes::TRAME_MALFORMEE)
}

/// Traduit un message du pont en requête du pipe.
///
/// **Liste fermée** : tout nom absent de ce `match` est refusé par
/// `message-inconnu`, y compris `OpenDesktopWindow`, que l'extension formule
/// et que l'agent ne connaît pas encore (`docs/extension.md` §3, §12).
pub fn requete_agent(kind: &str, args: Option<&RawValue>) -> Result<Request, &'static str> {
    match kind {
        // Sans champs : la charge utile éventuelle est ignorée plutôt que
        // refusée, l'extension envoyant `{}` par commodité.
        "Status" => Ok(Request::Status),
        "RequestUnlockWindow" => Ok(Request::RequestUnlockWindow),

        "ListEntries" => Ok(Request::ListEntries(champs::<ListArgs>(args)?)),

        // `TotpCode` porte désormais **deux origines**, exactement comme
        // `FillCredential`, et pour la même raison : un code à usage unique est
        // le second facteur, donc l'agent le soumet aux mêmes règles d'origine
        // pour la classe `Browser` (`docs/design.md` §6.2 point 6). Elles
        // traversent ici **telles quelles**, comme celles du remplissage — ce
        // relais ne les compare pas, ne les normalise pas, n'en comble aucune.
        //
        // Les deux champs sont `#[serde(default)]` côté protocole : une requête
        // qui les omet traverse donc avec deux chaînes vides, et c'est l'agent
        // qui la refuse. Combler ici offrirait précisément le contournement que
        // ces champs existent pour fermer.
        "TotpCode" => Ok(Request::TotpCode(champs::<TotpArgs>(args)?)),

        "CreateEntry" => Ok(Request::CreateEntry(champs::<EntryDraft>(args)?)),

        // `UpdateEntry` est **délibérément absent**, et son absence est une
        // protection de données, pas un oubli.
        //
        // Ce message n'est pas une mise à jour partielle : l'agent reconstruit
        // l'entrée entière depuis le `EntryDraft` reçu, corps secret compris.
        // Un `EntryDraft` sans générateur écrase donc la graine TOTP de
        // l'entrée. Et une classe `Browser` ne peut pas la préserver en la
        // renvoyant : `RevealTotpConfig` lui est fermé, précisément parce
        // qu'une graine TOTP est un second facteur qu'on ne « change » qu'en se
        // réinscrivant auprès du service.
        //
        // L'extension le sait et refuse déjà cette modification de son côté
        // (`extension/src/arriere-plan/service.js`). Son code réel n'émet donc
        // jamais ce nom — il ne vit que dans son transport factice, qui simule
        // l'agent. Le relayer quand même n'offrirait la destruction d'un second
        // facteur qu'à une extension compromise, sans servir un seul usage
        // légitime. Il tombe donc sur `message-inconnu` comme tout nom absent
        // de cette liste.
        //
        // Ce qu'il faudrait pour rouvrir la porte proprement est nommé dans
        // `docs/extension.md` §12 : un message ne changeant que le mot de passe,
        // ou une sémantique de mise à jour partielle.

        // Les deux origines partent **telles quelles**. Ce relais ne les
        // compare pas, ne les normalise pas, n'en déduit aucun domaine
        // enregistrable et n'en supprime aucune : la décision appartient à
        // `sidvault_agent::origin`, et tout traitement fait ici serait une
        // décision de sécurité prise par le mauvais composant
        // (`docs/design.md` §6.1).
        "FillCredential" => Ok(Request::FillCredential(champs::<FillArgs>(args)?)),

        _ => Err(codes::MESSAGE_INCONNU),
    }
}

/// Enveloppe d'une réponse à charge utile.
#[derive(Serialize)]
struct Enveloppe<'a, T: Serialize> {
    id: u64,
    ok: bool,
    kind: &'static str,
    #[serde(flatten)]
    corps: &'a T,
}

/// Enveloppe d'une réponse sans charge utile.
#[derive(Serialize)]
struct EnveloppeNue {
    id: u64,
    ok: bool,
    kind: &'static str,
}

/// Enveloppe d'un échec.
#[derive(Serialize)]
struct EnveloppeErreur<'a> {
    id: u64,
    ok: bool,
    error: &'a str,
}

#[derive(Serialize)]
struct Entrees<'a> {
    entries: &'a [EntrySummary],
}

/// Identifiant de l'entrée écrite.
///
/// **Nommé `entry_id`, et non `id`.** Le champ `id` d'une trame de réponse est
/// l'identifiant de corrélation, celui par lequel `transport.js` route la
/// réponse vers l'appel qui l'attend. `docs/extension.md` §3 décrit pourtant
/// la réponse à `CreateEntry` comme `{ "kind": "EntrySaved", "id": … }`, où
/// `id` est l'identifiant de l'entrée : les deux ne peuvent pas occuper le
/// même champ, et sacrifier la corrélation rendrait la réponse inatteignable.
/// L'identifiant de corrélation gagne donc, et celui de l'entrée voyage à
/// côté. L'extension ne lit aujourd'hui ni l'un ni l'autre après une
/// création ; l'écart est signalé dans le rapport de ce jalon plutôt que
/// tranché ici.
#[derive(Serialize)]
struct EntreeEcrite<'a> {
    entry_id: &'a str,
}

#[derive(Serialize)]
struct EvenementJson {
    event: &'static str,
    state: sidvault_proto::VaultState,
}

/// Sérialise une trame, dans un tampon qui s'effacera à sa destruction.
fn encoder<T: Serialize>(valeur: &T) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    serde_json::to_vec(valeur)
        .map(Zeroizing::new)
        .map_err(|_| codes::REPONSE_ILLISIBLE)
}

/// Traduit une réponse du pipe en trame du pont.
///
/// Le tampon rendu peut contenir un mot de passe — c'est le cas de
/// `Response::Secret` — et il s'efface donc à sa destruction. C'est le seul
/// endroit du relais où un secret existe, et il n'y vit que le temps d'une
/// écriture sur la sortie standard.
pub fn json_de_la_reponse(id: u64, reponse: &Response) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    match reponse {
        Response::Ok => encoder(&EnveloppeNue {
            id,
            ok: true,
            kind: "Ok",
        }),
        Response::Unlocked => encoder(&EnveloppeNue {
            id,
            ok: true,
            kind: "Unlocked",
        }),
        Response::Status(info) => encoder(&Enveloppe::<StatusInfo> {
            id,
            ok: true,
            kind: "Status",
            corps: info,
        }),
        Response::Entries(entrees) => encoder(&Enveloppe::<Entrees> {
            id,
            ok: true,
            kind: "Entries",
            corps: &Entrees { entries: entrees },
        }),
        Response::Secret(secret) => encoder(&Enveloppe::<RevealedSecret> {
            id,
            ok: true,
            kind: "Secret",
            corps: secret,
        }),
        Response::Totp(totp) => encoder(&Enveloppe::<TotpAnswer> {
            id,
            ok: true,
            kind: "Totp",
            corps: totp,
        }),
        Response::EntrySaved { id: entree } => encoder(&Enveloppe::<EntreeEcrite> {
            id,
            ok: true,
            kind: "EntrySaved",
            corps: &EntreeEcrite { entry_id: entree },
        }),
        Response::Error(erreur) => Ok(json_de_l_erreur(id, nom_de_l_erreur(erreur))),

        // Trois variantes qu'aucun message relayable ne peut produire :
        // `Hello` est consommé par la poignée de main, `Keyslots` répond à
        // `ListKeyslots` et `Generated` à une génération — deux messages que
        // la liste fermée de `requete_agent` ne transmet pas. Les recevoir
        // signalerait un agent qui ne répond pas à ce qu'on lui a demandé ;
        // `Generated` porte de surcroît un secret, qu'on ne va certainement
        // pas rendre à une demande qui ne l'a pas réclamé.
        Response::Hello(_) | Response::Keyslots(_) | Response::Generated(_) => {
            Err(codes::REPONSE_ILLISIBLE)
        }
    }
}

/// Traduit un échec en trame du pont. **Ne peut pas échouer** : c'est la
/// dernière chose que le relais puisse dire, et elle doit toujours pouvoir se
/// dire.
pub fn json_de_l_erreur(id: u64, code: &str) -> Zeroizing<Vec<u8>> {
    encoder(&EnveloppeErreur {
        id,
        ok: false,
        error: code,
    })
    .unwrap_or_else(|_| {
        // Inatteignable : sérialiser deux entiers et une chaîne ne peut pas
        // échouer. Le repli existe pour qu'aucun `unwrap` ne vive ici —
        // `panic = "abort"` ferait d'une panique la mort du processus, donc la
        // disparition de la seule voie par laquelle l'extension apprend
        // quelque chose.
        Zeroizing::new(br#"{"id":0,"ok":false,"error":"reponse-illisible"}"#.to_vec())
    })
}

/// Traduit un événement poussé par l'agent.
///
/// **Sans champ `id`**, et c'est ainsi que `transport.js` reconnaît un
/// événement : une trame sans identifiant part vers les abonnés, jamais vers
/// une requête en attente.
pub fn json_de_l_evenement(evenement: &Event) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    match evenement {
        Event::StateChanged { state } => encoder(&EvenementJson {
            event: "StateChanged",
            state: *state,
        }),
    }
}

/// Nom d'un `ErrorKind` sur le pont.
///
/// Écrit à la main plutôt que dérivé de `serde` : c'est ce nom que
/// `extension/src/commun/protocole.js` traduit en français, donc un contrat
/// que ce relais doit tenir mot pour mot. Le test
/// `chaque_erreur_porte_son_nom_serde` en vérifie l'accord avec l'encodage de
/// `serde`, de sorte qu'un renommage côté protocole se voie ici.
pub fn nom_de_l_erreur(erreur: &ErrorKind) -> &'static str {
    match erreur {
        ErrorKind::ProtocolVersionMismatch => "ProtocolVersionMismatch",
        ErrorKind::MalformedFrame => "MalformedFrame",
        ErrorKind::ClientNotAllowed => "ClientNotAllowed",
        ErrorKind::InvalidCredentials => "InvalidCredentials",
        ErrorKind::NoVault => "NoVault",
        ErrorKind::VaultLocked => "VaultLocked",
        ErrorKind::EntryNotFound => "EntryNotFound",
        ErrorKind::InvalidGeneratorParams => "InvalidGeneratorParams",
        ErrorKind::Internal => "Internal",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use sidvault_proto::message::{EntrySecretDraft, TotpDraft};
    use sidvault_proto::response::{EntryKindWire, SecretField};
    use sidvault_proto::{ManifestMode, SecretText, VaultState};

    fn valeur(octets: &[u8]) -> serde_json::Value {
        serde_json::from_slice(octets).expect("trame produite par ce module")
    }

    #[test]
    fn une_requete_du_pont_se_lit() {
        let texte = r#"{"pont":1,"id":7,"kind":"Status","args":{}}"#;
        let requete = requete_du_json(texte).unwrap();
        assert_eq!(requete.pont, Some(VERSION_PONT));
        assert_eq!(requete.id, 7);
        assert_eq!(requete.kind.as_deref(), Some("Status"));
        assert_eq!(requete.args.map(RawValue::get), Some("{}"));
    }

    #[test]
    fn un_json_de_forme_inconnue_est_refuse_sans_etre_confondu_avec_du_non_json() {
        for texte in [
            "42",
            "\"une chaine\"",
            "null",
            "[1,2,3]",
            r#"{"inattendu":true}"#,
            // Un identifiant présent mais inutilisable comme corrélation.
            r#"{"id":"sept","kind":"Status"}"#,
            r#"{"id":1.5,"kind":"Status"}"#,
            r#"{"id":-1,"kind":"Status"}"#,
        ] {
            assert_eq!(
                requete_du_json(texte).err(),
                Some(ErreurLecture::SansIdentifiant),
                "{texte}"
            );
        }
        for texte in ["", "{", "pas du json", r#"{"id":}"#] {
            assert_eq!(
                requete_du_json(texte).err(),
                Some(ErreurLecture::PasDuJson),
                "{texte}"
            );
        }
    }

    #[test]
    fn un_message_sans_kind_reste_correlable() {
        // Sans `kind`, la requête est lisible et porte un identifiant : elle
        // doit donc recevoir un refus qui l'atteigne, pas être ignorée.
        let requete = requete_du_json(r#"{"id":3}"#).unwrap();
        assert_eq!(requete.id, 3);
        assert_eq!(requete.kind, None);
    }

    #[test]
    fn les_six_messages_relayables_se_traduisent() {
        let cas: Vec<(&str, Option<String>)> = vec![
            ("Status", Some("{}".to_owned())),
            ("RequestUnlockWindow", Some("{}".to_owned())),
            (
                "ListEntries",
                Some(r#"{"folder":null,"tag":null,"search":null}"#.to_owned()),
            ),
            (
                "TotpCode",
                Some(
                    r#"{"id":"0102","origin":"https://exemple.fr","top_origin":"https://exemple.fr"}"#
                        .to_owned(),
                ),
            ),
            (
                "FillCredential",
                Some(
                    r#"{"origin":"https://exemple.fr","id":"0102","top_origin":"https://exemple.fr"}"#
                        .to_owned(),
                ),
            ),
            (
                "CreateEntry",
                Some(
                    r#"{"id":null,"kind":"Login","title":"exemple.fr","username":"camille",
                        "urls":["https://exemple.fr"],"folder":null,"tags":[],
                        "secret":{"password":"mdp","note":null,"totp":null}}"#
                        .to_owned(),
                ),
            ),
        ];
        for (kind, args) in cas {
            let brut = args
                .as_deref()
                .map(|t| RawValue::from_string(t.to_owned()).unwrap());
            let requete = requete_agent(kind, brut.as_deref())
                .unwrap_or_else(|code| panic!("{kind} refusé par {code}"));
            // La requête doit s'encoder pour le pipe : c'est la preuve que la
            // traduction est complète, charge utile comprise.
            assert!(requete.encode().is_ok(), "{kind}");
        }
    }

    #[test]
    fn les_messages_interdits_a_la_classe_browser_ne_sont_pas_relayes() {
        // Ni `Unlock`, qui porterait le mot de passe maître, ni `RevealSecret`,
        // qui permettrait d'énumérer le coffre, ni `DeleteEntry`. Le faux agent
        // refuse déjà `RevealSecret` de cette façon exacte.
        for kind in [
            "Unlock",
            "RevealSecret",
            "DeleteEntry",
            "Lock",
            "Hello",
            "ListKeyslots",
            "GeneratePassword",
            "GeneratePassphrase",
            // Formulé par l'extension, inexistant côté agent.
            "OpenDesktopWindow",
            // Existe côté agent, et **retiré volontairement** de la liste
            // relayable : l'agent reconstruit l'entrée entière depuis le
            // brouillon reçu, donc un brouillon sans générateur écraserait une
            // graine TOTP qu'une classe `Browser` n'a pas le droit de relire
            // pour la préserver. Voir le commentaire de `requete_agent`.
            "UpdateEntry",
            // Fantaisies.
            "",
            "status",
            "FILLCREDENTIAL",
        ] {
            assert_eq!(
                requete_agent(kind, None).err(),
                Some(codes::MESSAGE_INCONNU),
                "{kind}"
            );
        }
    }

    #[test]
    fn une_charge_utile_qui_ne_correspond_pas_est_une_trame_malformee() {
        let brut = RawValue::from_string(r#"{"origin":42}"#.to_owned()).unwrap();
        assert_eq!(
            requete_agent("FillCredential", Some(&brut)).err(),
            Some(codes::TRAME_MALFORMEE)
        );
        // Champs manquants : `FillArgs` exige `origin` et `id`.
        let brut = RawValue::from_string(r#"{}"#.to_owned()).unwrap();
        assert_eq!(
            requete_agent("FillCredential", Some(&brut)).err(),
            Some(codes::TRAME_MALFORMEE)
        );
    }

    #[test]
    fn une_origine_de_premier_niveau_omise_traverse_le_pont_vide() {
        // Le pont ne comble pas ce champ : c'est l'agent qui refuse. Combler
        // ici offrirait le contournement que `docs/design.md` §6.2 point 4
        // ferme explicitement.
        let brut =
            RawValue::from_string(r#"{"origin":"https://exemple.fr","id":"0102"}"#.to_owned())
                .unwrap();
        let Request::FillCredential(args) = requete_agent("FillCredential", Some(&brut)).unwrap()
        else {
            panic!("mauvaise variante");
        };
        assert_eq!(args.top_origin, "");
        assert_eq!(args.origin, "https://exemple.fr");
    }

    #[test]
    fn les_deux_origines_traversent_sans_etre_touchees() {
        // Une origine que l'agent refusera : le relais la transmet quand même,
        // **sans la corriger ni la juger**. C'est le seul comportement correct
        // — juger ici déplacerait la décision de sécurité.
        let brut = RawValue::from_string(
            r#"{"origin":"http://EXEMPLE.fr.","id":"0102","top_origin":"https://autre.invalid"}"#
                .to_owned(),
        )
        .unwrap();
        let Request::FillCredential(args) = requete_agent("FillCredential", Some(&brut)).unwrap()
        else {
            panic!("mauvaise variante");
        };
        assert_eq!(args.origin, "http://EXEMPLE.fr.");
        assert_eq!(args.top_origin, "https://autre.invalid");
    }

    /// Les deux origines d'un `TotpCode` traversent comme celles d'un
    /// remplissage : **sans être touchées**, et une origine omise reste vide.
    ///
    /// C'est la même propriété, sur le message qui protège le second facteur
    /// (`docs/design.md` §6.2 point 6). Le relais n'a pas à juger : combler
    /// `top_origin` depuis `origin` offrirait à qui l'aurait lancé le
    /// contournement consistant à omettre le champ, et corriger une origine
    /// hostile déplacerait la décision de sécurité vers le composant le moins
    /// fiable.
    #[test]
    fn les_origines_d_un_code_totp_traversent_sans_etre_touchees() {
        let brut = RawValue::from_string(
            r#"{"id":"0102","origin":"http://EXEMPLE.fr.","top_origin":"https://autre.invalid"}"#
                .to_owned(),
        )
        .unwrap();
        let Request::TotpCode(args) = requete_agent("TotpCode", Some(&brut)).unwrap() else {
            panic!("mauvaise variante");
        };
        assert_eq!(args.origin, "http://EXEMPLE.fr.");
        assert_eq!(args.top_origin, "https://autre.invalid");

        // Une requête d'un client compilé avant ces champs : elle traverse, et
        // c'est l'agent qui refuse — le relais ne devine rien.
        let brut = RawValue::from_string(r#"{"id":"0102"}"#.to_owned()).unwrap();
        let Request::TotpCode(args) = requete_agent("TotpCode", Some(&brut)).unwrap() else {
            panic!("mauvaise variante");
        };
        assert_eq!(args.id, "0102");
        assert_eq!(args.origin, "");
        assert_eq!(args.top_origin, "");

        // Et un cadre sans sommet ne comble pas le sommet.
        let brut =
            RawValue::from_string(r#"{"id":"0102","origin":"https://exemple.fr"}"#.to_owned())
                .unwrap();
        let Request::TotpCode(args) = requete_agent("TotpCode", Some(&brut)).unwrap() else {
            panic!("mauvaise variante");
        };
        assert_eq!(args.origin, "https://exemple.fr");
        assert_eq!(args.top_origin, "");
    }

    #[test]
    fn le_statut_se_traduit_a_plat_comme_la_fenetre_le_lit() {
        let reponse = Response::Status(StatusInfo {
            state: VaultState::Unlocked,
            protocol_version: 1,
            manifest_mode: ManifestMode::Development,
            vault_present: true,
        });
        let trame = json_de_la_reponse(9, &reponse).unwrap();
        assert_eq!(
            valeur(&trame),
            valeur(
                br#"{"id":9,"ok":true,"kind":"Status","state":"Unlocked",
                     "protocol_version":1,"manifest_mode":"Development","vault_present":true}"#
            )
        );
    }

    #[test]
    fn le_secret_se_traduit_dans_la_forme_que_l_extension_lit() {
        // `value` et `username`, pas un champ `password` : c'est
        // `RevealedSecret`, et `docs/extension.md` §3 raconte l'erreur qu'une
        // rédaction antérieure de l'extension avait faite là.
        let reponse = Response::Secret(RevealedSecret {
            field: SecretField::Password,
            value: SecretText::new("s3cr3t-de-test".to_owned()),
            username: Some("camille".to_owned()),
        });
        let trame = json_de_la_reponse(4, &reponse).unwrap();
        assert_eq!(
            valeur(&trame),
            valeur(
                br#"{"id":4,"ok":true,"kind":"Secret","field":"Password",
                     "value":"s3cr3t-de-test","username":"camille"}"#
            )
        );
    }

    #[test]
    fn les_autres_reponses_utiles_se_traduisent() {
        let entree = EntrySummary {
            id: "0102".to_owned(),
            kind: EntryKindWire::Login,
            title: "GitHub".to_owned(),
            username: Some("moi".to_owned()),
            urls: vec!["https://github.com".to_owned()],
            folder: None,
            tags: Vec::new(),
            created_at: 1,
            updated_at: 2,
            has_totp: false,
            origin_match: None,
        };
        let trame = json_de_la_reponse(1, &Response::Entries(vec![entree])).unwrap();
        let lue = valeur(&trame);
        assert_eq!(lue["kind"], "Entries");
        assert_eq!(lue["entries"][0]["title"], "GitHub");
        assert_eq!(lue["entries"][0]["urls"][0], "https://github.com");

        let trame = json_de_la_reponse(2, &Response::Ok).unwrap();
        assert_eq!(valeur(&trame), valeur(br#"{"id":2,"ok":true,"kind":"Ok"}"#));

        let trame = json_de_la_reponse(3, &Response::Unlocked).unwrap();
        assert_eq!(
            valeur(&trame),
            valeur(br#"{"id":3,"ok":true,"kind":"Unlocked"}"#)
        );

        let trame = json_de_la_reponse(
            5,
            &Response::Totp(TotpAnswer {
                code: "123456".to_owned(),
                seconds_remaining: 12,
            }),
        )
        .unwrap();
        assert_eq!(
            valeur(&trame),
            valeur(br#"{"id":5,"ok":true,"kind":"Totp","code":"123456","seconds_remaining":12}"#)
        );

        let trame = json_de_la_reponse(
            6,
            &Response::EntrySaved {
                id: "0a0b".to_owned(),
            },
        )
        .unwrap();
        let lue = valeur(&trame);
        // L'identifiant de corrélation garde le champ `id` : sans lui, la
        // réponse n'atteindrait pas l'appel qui l'attend.
        assert_eq!(lue["id"], 6);
        assert_eq!(lue["entry_id"], "0a0b");
    }

    #[test]
    fn une_reponse_hors_du_pont_est_refusee_plutot_que_devinee() {
        for reponse in [
            Response::Keyslots(Vec::new()),
            Response::Generated(SecretText::new("mot-de-passe-genere".to_owned())),
        ] {
            assert_eq!(
                json_de_la_reponse(1, &reponse).err(),
                Some(codes::REPONSE_ILLISIBLE)
            );
        }
    }

    #[test]
    fn un_secret_genere_ne_finit_jamais_dans_une_trame() {
        // Complément du test ci-dessus, écrit du point de vue de la fuite :
        // même refusée, la traduction ne doit rien avoir laissé passer.
        let reponse = Response::Generated(SecretText::new("mot-de-passe-genere".to_owned()));
        let refus = json_de_la_reponse(1, &reponse);
        assert!(refus.is_err());
        let code = refus.err().unwrap();
        assert!(!code.contains("mot-de-passe"), "{code}");
    }

    #[test]
    fn chaque_erreur_de_l_agent_se_traduit_par_son_nom() {
        let trame = json_de_l_erreur(8, nom_de_l_erreur(&ErrorKind::VaultLocked));
        assert_eq!(
            valeur(&trame),
            valeur(br#"{"id":8,"ok":false,"error":"VaultLocked"}"#)
        );
    }

    /// Le nom rendu par [`nom_de_l_erreur`] doit être celui que `serde` écrit,
    /// sans quoi le relais et l'agent nommeraient la même erreur de deux
    /// façons — et la table française de l'extension est indexée par ce nom.
    #[test]
    fn chaque_erreur_porte_son_nom_serde() {
        let mut toutes: Vec<ErrorKind> = ErrorKind::ALL.to_vec();
        toutes.push(ErrorKind::Internal);
        for erreur in toutes {
            let attendu = serde_json::to_string(&erreur).unwrap();
            assert_eq!(
                format!("\"{}\"", nom_de_l_erreur(&erreur)),
                attendu,
                "{erreur:?}"
            );
        }
    }

    #[test]
    fn l_evenement_n_a_pas_d_identifiant() {
        let trame = json_de_l_evenement(&Event::StateChanged {
            state: VaultState::Locked,
        })
        .unwrap();
        assert_eq!(
            valeur(&trame),
            valeur(br#"{"event":"StateChanged","state":"Locked"}"#)
        );
        // La présence d'un `id` ferait router cette trame vers une requête en
        // attente au lieu des abonnés (`transport.js`).
        assert!(valeur(&trame).get("id").is_none());
    }

    #[test]
    fn un_brouillon_avec_graine_totp_traverse_le_pont() {
        // L'extension n'envoie pas de graine (elle n'en a pas), mais le pont ne
        // doit pas être ce qui l'empêche : la forme complète d'`EntryDraft`
        // doit passer, sinon une évolution de l'extension échouerait ici sans
        // raison.
        let brut = RawValue::from_string(
            r#"{"id":null,"kind":"SecureNote","title":"t","username":null,"urls":[],
                "folder":"Dossier","tags":["a"],
                "secret":{"password":null,"note":"note",
                          "totp":{"secret_base32":"JBSWY3DPEHPK3PXP","digits":6,
                                  "period_secs":30,"algorithm":"sha1"}}}"#
                .to_owned(),
        )
        .unwrap();
        let Request::CreateEntry(brouillon) = requete_agent("CreateEntry", Some(&brut)).unwrap()
        else {
            panic!("mauvaise variante");
        };
        assert_eq!(brouillon.kind, EntryKindWire::SecureNote);
        assert_eq!(brouillon.folder.as_deref(), Some("Dossier"));
        assert!(matches!(
            brouillon.secret,
            EntrySecretDraft {
                totp: Some(TotpDraft { digits: 6, .. }),
                ..
            }
        ));
    }
}
