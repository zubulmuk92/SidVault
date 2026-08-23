//! Sonde de développement : demande à l'agent la configuration complète d'un
//! générateur TOTP.
//!
//! **Pourquoi cet exemple existe.** `RevealTotpConfig` est ouvert aux classes
//! `Terminal` et `Renderer` et fermé à `Browser` (`sidvault_proto::policy`), et
//! aucun client livré ne sait l'émettre : `sidvault-testclient` ne connaît pas la
//! commande, `sidvault-ui` appartient à un autre jalon. Vérifier ce chemin contre
//! un agent réel — et vérifier le **refus** opposé à la classe qui n'y a pas
//! droit — exige donc un émetteur ; le voici, réduit à cela. Même rôle que
//! `examples/demande-fenetre.rs` et `examples/remplir-identifiant.rs`.
//!
//! **Ce n'est pas un composant du produit** : un exemple `cargo`, jamais
//! installé, jamais présent dans le manifeste d'empreintes d'un installeur. Pour
//! que l'agent lui accorde une classe en mode développement, copiez-le dans son
//! répertoire sous l'un des noms de `sidvault_agent::manifest::KNOWN_CLIENTS` :
//!
//! ```text
//! copy target\debug\examples\lire-config-totp.exe target\debug\sidvault-ui.exe
//! copy target\debug\examples\lire-config-totp.exe target\debug\sidvault-proxy.exe
//! ```
//!
//! Le premier nom donne la classe `Renderer` — celle qui doit être servie — le
//! second la classe `Browser`, qui doit être refusée. **Les deux copies ne
//! doivent pas être identiques octet pour octet** : le manifeste refuserait de
//! démarrer sur une même empreinte associée à deux classes (P19), ce qui est la
//! bonne réaction. Ajoutez un octet à l'une des deux — la charge utile d'un
//! exécutable PE tolère un surplus en fin de fichier.
//!
//! Le manifeste étant reconstruit au **démarrage** de l'agent, les copies doivent
//! précéder son lancement.
//!
//! # Ce que cette sonde n'imprime jamais
//!
//! **La graine.** L'URI rendue par l'agent la porte ; cette sonde la remplace par
//! le nombre de caractères qu'elle occupe et laisse voir tout le reste, c'est-à-dire
//! précisément ce qu'il s'agit de démontrer : le nombre de chiffres, le pas et la
//! fonction de condensation, tels qu'ils sont stockés. Un secret n'a pas à
//! traverser une sortie de terminal que quelqu'un recopiera dans un rapport.
//!
//! Usage : `<chemin-du-pipe>`, puis des commandes sur l'entrée standard, une par
//! ligne :
//!
//! - `status`
//! - `list` — identifiants et titres, jamais un secret
//! - `config <id>` — la configuration complète du générateur
//! - `graine <id>` — l'ancien message, qui ne rend que la graine
//! - `quit`

use std::fs::OpenOptions;
use std::io::{BufRead, Read, Write};

use sidvault_proto::codec::{encode_frame, FrameDecoder, EVENT_CORRELATION_ID};
use sidvault_proto::message::{HelloArgs, ListArgs, RevealArgs, RevealReason, RevealTotpArgs};
use sidvault_proto::response::SecretField;
use sidvault_proto::{Event, Request, Response, PROTOCOL_VERSION};

fn main() -> std::process::ExitCode {
    let Some(chemin) = std::env::args().nth(1) else {
        eprintln!("usage : lire-config-totp <chemin-du-pipe>");
        return std::process::ExitCode::FAILURE;
    };

    let mut pipe = match OpenOptions::new().read(true).write(true).open(&chemin) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("connexion échouée : {e}");
            return std::process::ExitCode::FAILURE;
        }
    };
    let mut decodeur = FrameDecoder::new();
    let mut prochain_id = 1u64;

    if let Err(e) = appeler(
        &mut pipe,
        &mut decodeur,
        &mut prochain_id,
        &Request::Hello(HelloArgs {
            protocol_version: PROTOCOL_VERSION,
        }),
    ) {
        eprintln!("poignée de main échouée : {e}");
        return std::process::ExitCode::FAILURE;
    }
    imprimer("HELLO ok");

    for ligne in std::io::stdin().lock().lines() {
        let Ok(ligne) = ligne else { break };
        let ligne = ligne.trim().to_owned();
        let mut morceaux = ligne.split(' ');
        let requete = match morceaux.next().unwrap_or("") {
            "" => continue,
            "quit" | "exit" => break,
            "status" => Request::Status,
            "list" => Request::ListEntries(ListArgs {
                folder: None,
                tag: None,
                search: None,
                origin: String::new(),
            }),
            "config" => match morceaux.next() {
                Some(id) => Request::RevealTotpConfig(RevealTotpArgs {
                    id: id.to_owned(),
                    reason: RevealReason::Display,
                }),
                None => {
                    imprimer("ERR usage : config <id>");
                    continue;
                }
            },
            "graine" => match morceaux.next() {
                Some(id) => Request::RevealSecret(RevealArgs {
                    id: id.to_owned(),
                    field: SecretField::TotpSeed,
                    reason: RevealReason::Display,
                }),
                None => {
                    imprimer("ERR usage : graine <id>");
                    continue;
                }
            },
            inconnue => {
                imprimer(&format!("ERR commande inconnue : {inconnue}"));
                continue;
            }
        };

        match appeler(&mut pipe, &mut decodeur, &mut prochain_id, &requete) {
            Ok(reponse) => imprimer(&rendre(&reponse)),
            Err(e) => {
                eprintln!("erreur : {e}");
                return std::process::ExitCode::FAILURE;
            }
        }
    }

    std::process::ExitCode::SUCCESS
}

fn imprimer(ligne: &str) {
    println!("{ligne}");
    let _ = std::io::stdout().flush();
}

/// Remplace la valeur du paramètre `secret` d'une URI `otpauth://` par le nombre
/// de caractères qu'elle occupait, et laisse tout le reste lisible.
///
/// C'est cette fonction qui permet d'imprimer une transcription : les trois
/// paramètres apparaissent tels que l'agent les a rendus, la graine non.
fn masquer_la_graine(uri: &str) -> String {
    const MARQUE: &str = "secret=";
    let Some(debut) = uri.find(MARQUE) else {
        return "(forme inattendue : aucun paramètre secret)".to_owned();
    };
    let apres = debut + MARQUE.len();
    let fin = uri[apres..]
        .find('&')
        .map(|decalage| apres + decalage)
        .unwrap_or(uri.len());
    format!(
        "{}{MARQUE}<{} caractères masqués>{}",
        &uri[..debut],
        fin - apres,
        &uri[fin..]
    )
}

/// Rend une réponse en une ligne, sans jamais imprimer de secret.
fn rendre(reponse: &Response) -> String {
    match reponse {
        Response::Secret(secret) => match secret.field {
            SecretField::TotpConfig => format!(
                "CONFIG champ={:?} uri={}",
                secret.field,
                masquer_la_graine(secret.value.expose())
            ),
            // La graine seule : sa longueur suffit à distinguer « servie » de
            // « refusée », et rien de plus n'a besoin d'atteindre l'écran.
            autre => format!(
                "SECRET champ={autre:?} longueur={} (valeur non imprimée)",
                secret.value.len()
            ),
        },
        Response::Entries(entrees) => {
            let mut sortie = format!("ENTRIES n={}", entrees.len());
            for entree in entrees {
                sortie.push_str(&format!(
                    "\n  {} titre={} utilisateur={} totp={}",
                    entree.id,
                    entree.title,
                    entree.username.as_deref().unwrap_or("(aucun)"),
                    entree.has_totp
                ));
            }
            sortie
        }
        Response::Status(info) => format!(
            "STATUS state={} vault_present={} manifest_mode={:?}",
            info.state, info.vault_present, info.manifest_mode
        ),
        Response::Error(erreur) => format!("ERROR {erreur:?} — {erreur}"),
        autre => format!("{autre:?}"),
    }
}

/// Envoie une requête et attend sa réponse corrélée, en imprimant les
/// événements rencontrés en chemin.
fn appeler(
    pipe: &mut std::fs::File,
    decodeur: &mut FrameDecoder,
    prochain_id: &mut u64,
    requete: &Request,
) -> std::io::Result<Response> {
    let id = *prochain_id;
    *prochain_id += 1;
    let corps = requete
        .encode()
        .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
    let trame = encode_frame(id, &corps).map_err(|e| std::io::Error::other(format!("{e:?}")))?;
    pipe.write_all(&trame)?;

    loop {
        let trame = loop {
            if let Some(t) = decodeur
                .try_decode()
                .map_err(|e| std::io::Error::other(format!("{e:?}")))?
            {
                break t;
            }
            let mut tampon = [0u8; 4096];
            let n = pipe.read(&mut tampon)?;
            if n == 0 {
                return Err(std::io::Error::other("l'agent a fermé la connexion"));
            }
            decodeur.feed(&tampon[..n]);
        };

        if trame.correlation_id == EVENT_CORRELATION_ID {
            if let Ok(Event::StateChanged { state }) = Event::decode(&trame.body) {
                imprimer(&format!("EVENT {state}"));
            }
            continue;
        }
        if trame.correlation_id != id {
            continue;
        }
        return Response::decode(&trame.body).map_err(|e| std::io::Error::other(format!("{e:?}")));
    }
}
