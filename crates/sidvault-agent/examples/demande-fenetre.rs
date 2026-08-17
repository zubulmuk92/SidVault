//! Sonde de développement : demande à l'agent sa fenêtre de déverrouillage
//! native.
//!
//! **Pourquoi cet exemple existe.** `RequestUnlockWindow` est la seule voie de
//! déverrouillage des classes `Renderer` et `Browser` (`docs/design.md` §7.1),
//! et aucun client existant ne sait encore l'émettre : `sidvault-testclient`
//! ne connaît pas la commande, et `sidvault-ui` appartient à un autre jalon.
//! Vérifier ce chemin de bout en bout exige donc un émetteur ; le voici,
//! réduit à cela.
//!
//! **Ce n'est pas un composant du produit** : un exemple `cargo`, jamais
//! installé, jamais présent dans le manifeste d'empreintes d'un installeur.
//! Pour être accepté par l'agent en mode développement, copiez-le dans le
//! répertoire de l'agent sous l'un des noms connus de
//! `sidvault_agent::manifest::KNOWN_CLIENTS` : `sidvault-ui.exe` lui donne la
//! classe `Renderer`, c'est-à-dire précisément celle qui ne peut pas porter le
//! mot de passe maître.
//!
//! Usage : `<chemin-du-pipe>`, puis des commandes sur l'entrée standard, une
//! par ligne — `fenetre`, `status`, `quit`. Chaque ligne produit une ligne de
//! sortie.

use std::fs::OpenOptions;
use std::io::{BufRead, Read, Write};

use sidvault_proto::codec::{encode_frame, FrameDecoder, EVENT_CORRELATION_ID};
use sidvault_proto::message::HelloArgs;
use sidvault_proto::{Event, Request, Response, PROTOCOL_VERSION};

fn main() -> std::process::ExitCode {
    let Some(chemin) = std::env::args().nth(1) else {
        eprintln!("usage : demande-fenetre <chemin-du-pipe>");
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
    println!("HELLO ok");
    let _ = std::io::stdout().flush();

    for ligne in std::io::stdin().lock().lines() {
        let Ok(ligne) = ligne else { break };
        let requete = match ligne.trim() {
            "" => continue,
            "quit" | "exit" => break,
            "fenetre" => Request::RequestUnlockWindow,
            "status" => Request::Status,
            inconnue => {
                println!("ERR commande inconnue : {inconnue}");
                let _ = std::io::stdout().flush();
                continue;
            }
        };
        match appeler(&mut pipe, &mut decodeur, &mut prochain_id, &requete) {
            Ok(reponse) => println!("{reponse:?}"),
            Err(e) => {
                eprintln!("erreur : {e}");
                return std::process::ExitCode::FAILURE;
            }
        }
        let _ = std::io::stdout().flush();
    }

    std::process::ExitCode::SUCCESS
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
                println!("EVENT {state}");
                let _ = std::io::stdout().flush();
            }
            continue;
        }
        if trame.correlation_id != id {
            continue;
        }
        return Response::decode(&trame.body).map_err(|e| std::io::Error::other(format!("{e:?}")));
    }
}
