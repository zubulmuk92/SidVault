#![no_main]
//! Cible de fuzzing du codec du pipe (`sidvault_proto::codec`) et du décodage
//! des requêtes (`sidvault_proto::Request`), pilotés ensemble comme un client
//! les pilote.
//!
//! C'est la cible que `sidvault_proto::codec` nomme en tête de module : sa
//! totalité est promise « prouvée par fuzzing », `panic = "abort"`
//! (`docs/j2a-spec.md` §5.5) supprimant tout isolement par connexion. Un client
//! du pipe n'est pas de confiance — la fenêtre de bureau et le relais du
//! navigateur en sont — et le décodeur de trame est la première chose que ses
//! octets touchent.
//!
//! # Ce qui est affirmé, au-delà de « ne panique pas »
//!
//! 1. **Jamais une trame partielle prise pour complète.** Chaque trame rendue
//!    est réencodée par `encode_frame` et confrontée aux octets consommés : ils
//!    doivent coïncider, octet pour octet, à la position exacte. Un décodeur
//!    qui rendrait un corps tronqué échouerait ici.
//! 2. **La longueur consommée est exactement celle annoncée.** `pending_len`
//!    diminue de `4 + N`, ni plus ni moins, à chaque trame extraite.
//! 3. **Les bornes du champ `N` sont respectées.** Toute trame rendue a
//!    `8 + corps.len()` dans `MIN_FRAME_LEN..=MAX_FRAME_LEN`.
//! 4. **`is_event()` est exactement « identifiant de corrélation nul ».**
//! 5. **La fragmentation ne change pas l'issue.** Le même flux est décodé en un
//!    bloc puis octet par octet ; les deux suites de résultats doivent être
//!    identiques. C'est le cas ordinaire d'un tube, et celui qu'un test
//!    alimentant tout d'un coup ne verrait jamais.
//! 6. **Le décodage d'une requête ne change pas son type.**
//!    `Request::decode_payload(kind, …)` rend une requête dont `kind()` est
//!    `kind` : sans quoi la table d'autorisation du §4.3, appliquée à
//!    l'enveloppe avant que la charge utile ne soit lue, autoriserait un
//!    message et en exécuterait un autre.
//!
//! L'entrée est un flux d'octets brut, exactement ce qu'un client écrit sur le
//! pipe : les graines du corpus sont donc de vraies trames.

use sidvault_proto::codec::{encode_frame, FrameDecoder, MAX_FRAME_LEN, MIN_FRAME_LEN};
use sidvault_proto::{CodecError, DecodedFrame, Request};

/// Nombre de trames extraites au plus par flux : au-delà, la cible ne teste que
/// sa propre boucle.
const MAX_TRAMES: usize = 64;

/// Issue d'une extraction, sous une forme comparable d'un découpage à l'autre.
#[derive(Debug, PartialEq, Eq)]
enum Issue {
    /// Une trame complète.
    Trame(DecodedFrame),
    /// Le tampon ne contient pas encore de trame complète, et le flux est
    /// épuisé.
    Incomplete,
    /// Longueur annoncée hors bornes : `docs/j2a-spec.md` §5.1 exige la
    /// fermeture, et le décodeur ne doit plus servir.
    Erreur(CodecError),
    /// Le plafond de trames de la cible a été atteint.
    Assez,
}

/// Décode un flux présenté en morceaux, et contrôle au passage les invariants
/// locaux à chaque trame.
fn suite(morceaux: &[&[u8]]) -> Vec<Issue> {
    let mut decodeur = FrameDecoder::new();
    let mut issues = Vec::new();

    for morceau in morceaux {
        decodeur.feed(morceau);
        loop {
            if issues.len() >= MAX_TRAMES {
                issues.push(Issue::Assez);
                return issues;
            }
            let avant = decodeur.pending_len();
            match decodeur.try_decode() {
                Ok(Some(trame)) => {
                    // Invariant 3.
                    let n = 8 + trame.body.len();
                    assert!(
                        n >= MIN_FRAME_LEN as usize && n <= MAX_FRAME_LEN as usize,
                        "trame rendue avec N = {n}, hors \
                         {MIN_FRAME_LEN}..={MAX_FRAME_LEN}"
                    );
                    // Invariant 2.
                    assert_eq!(
                        avant - decodeur.pending_len(),
                        4 + n,
                        "trame de N = {n} extraite en consommant autre chose \
                         que 4 + N octets"
                    );
                    // Invariant 4.
                    assert_eq!(trame.is_event(), trame.correlation_id == 0);
                    issues.push(Issue::Trame(trame));
                }
                Ok(None) => break,
                Err(erreur) => {
                    // Le décodeur est inutilisable après cette erreur : la
                    // documentation du module le dit, la cible s'y tient.
                    issues.push(Issue::Erreur(erreur));
                    return issues;
                }
            }
        }
    }

    issues.push(Issue::Incomplete);
    issues
}

/// Invariant 1 : les trames rendues, réencodées bout à bout, reproduisent le
/// préfixe du flux dont elles viennent.
fn verifier_contre_l_entree(donnees: &[u8], issues: &[Issue]) {
    let mut position = 0usize;
    for issue in issues {
        let Issue::Trame(trame) = issue else {
            continue;
        };
        let reencodee = encode_frame(trame.correlation_id, &trame.body)
            .expect("une trame déjà décodée doit être réencodable");
        let fin = position + reencodee.len();
        assert!(
            fin <= donnees.len(),
            "trame de {} octets rendue alors que le flux n'en contient plus \
             assez à la position {position}",
            reencodee.len()
        );
        assert_eq!(
            &reencodee[..],
            &donnees[position..fin],
            "trame réencodée différente des octets consommés à {position}"
        );
        position = fin;
    }
}

/// Pilote le décodage d'une requête comme l'agent le fait : l'enveloppe
/// d'abord — c'est tout ce qu'il lit avant d'appliquer sa table
/// d'autorisation — puis la charge utile, une fois le type connu.
fn decoder_requete(corps: &[u8]) {
    let Ok(enveloppe) = Request::decode_envelope(corps) else {
        return;
    };
    let Ok(requete) = Request::decode_payload(enveloppe.kind, &enveloppe.payload) else {
        return;
    };
    // Invariant 6.
    assert_eq!(
        requete.kind(),
        enveloppe.kind,
        "le décodage de la charge utile a changé le type de la requête"
    );
    // Réencoder ne doit pas paniquer non plus ; l'issue n'est pas contrainte.
    let _ = requete.encode();
}

libfuzzer_sys::fuzz_target!(|donnees: &[u8]| {
    let en_bloc = suite(&[donnees]);

    // Alimentation octet par octet : le cas ordinaire d'un tube, et celui où un
    // décodeur incrémental se trompe.
    let morceaux: Vec<&[u8]> = donnees.chunks(1).collect();
    let octet_par_octet = suite(&morceaux);

    // Invariant 5.
    assert_eq!(
        en_bloc, octet_par_octet,
        "le découpage de l'alimentation change l'issue"
    );

    verifier_contre_l_entree(donnees, &en_bloc);

    for issue in &en_bloc {
        if let Issue::Trame(trame) = issue {
            decoder_requete(&trame.body);
        }
    }

    // Et l'autre sens : le flux pris pour un corps de requête, encadré d'une
    // trame bien formée. Sans cela, atteindre le décodage d'un message
    // exigerait du fuzzer qu'il devine d'abord une trame valide, et la
    // quasi-totalité de son budget partirait dans le préfixe de longueur.
    let (identifiant, corps) = match donnees.len() {
        0..=7 => (0u64, donnees),
        _ => {
            let (tete, reste) = donnees.split_at(8);
            let mut octets = [0u8; 8];
            octets.copy_from_slice(tete);
            (u64::from_le_bytes(octets), reste)
        }
    };
    if corps.len() + 8 > MAX_FRAME_LEN as usize {
        // Entrée démesurée (`-max_len` très haut) : il n'y a plus de trame
        // valide à fabriquer, et `encode_frame` a déjà son propre test de
        // refus.
        return;
    }
    let trame = encode_frame(identifiant, corps).expect("corps borné juste au-dessus");
    let mut decodeur = FrameDecoder::new();
    decodeur.feed(&trame);
    let decodee = decodeur
        .try_decode()
        .expect("une trame produite par encode_frame se décode")
        .expect("une trame complète est complète");
    assert_eq!(decodee.correlation_id, identifiant);
    assert_eq!(decodee.body, corps);
    decoder_requete(&decodee.body);
});
