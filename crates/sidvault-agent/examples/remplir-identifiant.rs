//! Sonde de développement : demande à l'agent un remplissage automatique.
//!
//! **Pourquoi cet exemple existe.** `FillCredential` est réservé à la classe de
//! confiance `Browser` (`sidvault_proto::policy`), et aucun client livré n'en
//! est membre : le proxy navigateur appartient à un jalon ultérieur.
//! `sidvault-testclient` ne connaît pas la commande, `sidvault-ui` est de classe
//! `Renderer` et se verrait refuser le message. Vérifier ce chemin contre un
//! agent réel exige donc un émetteur de classe `Browser` ; le voici, réduit à
//! cela — même rôle que `examples/demande-fenetre.rs` pour la fenêtre native.
//!
//! **Ce n'est pas un composant du produit** : un exemple `cargo`, jamais
//! installé, jamais présent dans le manifeste d'empreintes d'un installeur. Pour
//! que l'agent lui accorde la classe `Browser` en mode développement, copiez-le
//! dans le répertoire de l'agent sous le nom que
//! `sidvault_agent::manifest::KNOWN_CLIENTS` associe à cette classe :
//!
//! ```text
//! copy target\debug\examples\remplir-identifiant.exe target\debug\sidvault-proxy.exe
//! ```
//!
//! Le manifeste étant reconstruit au **démarrage** de l'agent, la copie doit
//! précéder son lancement.
//!
//! # Ce que cette sonde ne peut pas faire, et c'est le sujet
//!
//! Elle ne peut pas déverrouiller le coffre (`Unlock` est réservé à `Terminal`),
//! ni révéler un secret (`RevealSecret` est refusé à `Browser`). Elle ne peut
//! obtenir un mot de passe que par `remplir`, et seulement pour une entrée dont
//! l'origine enregistrée correspond exactement. C'est précisément la propriété à
//! démontrer.
//!
//! # Le code TOTP suit le même chemin, et c'est neuf
//!
//! `TotpCode` porte désormais les deux mêmes origines que `FillCredential`, et
//! l'agent leur applique le même verdict pour cette classe (`docs/design.md`
//! §6.2 point 6). Cette sonde est le seul émetteur de classe `Browser` du dépôt :
//! `sidvault-testclient` est de classe `Terminal` et n'émet aucune origine, la
//! fenêtre de bureau est de classe `Renderer`. Les commandes `code` et
//! `code-cadre` existent donc pour que la symétrie soit vérifiable contre un
//! agent réel, depuis la seule classe à qui elle s'applique — y compris le cas
//! qui compte le plus, `code-sans-origine`, qui reproduit exactement ce que tout
//! client émettait avant ce jalon et à quoi l'agent répondait par un code.
//!
//! Usage : `<chemin-du-pipe>`, puis des commandes sur l'entrée standard, une par
//! ligne :
//!
//! - `status`
//! - `list` — identifiants et URLs des entrées, jamais un secret
//! - `reveal <id>` — doit être refusé : cette classe n'y a pas droit
//! - `remplir <origine> <id>`
//! - `remplir-cadre <origine-cadre> <origine-sommet> <id>`
//! - `code <origine> <id>`
//! - `code-cadre <origine-cadre> <origine-sommet> <id>`
//! - `code-sans-origine <id>` — doit être refusé
//! - `quit`

use std::fs::OpenOptions;
use std::io::{BufRead, Read, Write};

use sidvault_proto::codec::{encode_frame, FrameDecoder, EVENT_CORRELATION_ID};
use sidvault_proto::message::{FillArgs, HelloArgs, ListArgs, RevealArgs, RevealReason, TotpArgs};
use sidvault_proto::response::SecretField;
use sidvault_proto::{Event, Request, Response, PROTOCOL_VERSION};

fn main() -> std::process::ExitCode {
    let Some(chemin) = std::env::args().nth(1) else {
        eprintln!("usage : remplir-identifiant <chemin-du-pipe>");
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
            "reveal" => match morceaux.next() {
                Some(id) => Request::RevealSecret(RevealArgs {
                    id: id.to_owned(),
                    field: SecretField::Password,
                    reason: RevealReason::Autofill,
                }),
                None => {
                    imprimer("ERR usage : reveal <id>");
                    continue;
                }
            },
            // L'origine d'abord, l'identifiant ensuite : l'ordre du message.
            // Le document de premier niveau vaut l'origine du cadre, ce qui est
            // le cas du formulaire de la page elle-même.
            "remplir" => match (morceaux.next(), morceaux.next()) {
                (Some(origine), Some(id)) => Request::FillCredential(FillArgs {
                    origin: origine.to_owned(),
                    id: id.to_owned(),
                    top_origin: origine.to_owned(),
                }),
                // Une origine vide est un cas de test légitime : elle doit être
                // refusée, pas rendue impossible à envoyer.
                (Some(id), None) => Request::FillCredential(FillArgs {
                    origin: String::new(),
                    id: id.to_owned(),
                    top_origin: String::new(),
                }),
                _ => {
                    imprimer("ERR usage : remplir <origine> <id>");
                    continue;
                }
            },
            // Remplissage depuis une iframe : les deux origines sont dictées
            // séparément, pour éprouver §6.2 point 4 depuis un vrai client.
            "remplir-cadre" => match (morceaux.next(), morceaux.next(), morceaux.next()) {
                (Some(cadre), Some(sommet), Some(id)) => Request::FillCredential(FillArgs {
                    origin: cadre.to_owned(),
                    id: id.to_owned(),
                    top_origin: sommet.to_owned(),
                }),
                _ => {
                    imprimer("ERR usage : remplir-cadre <origine-cadre> <origine-sommet> <id>");
                    continue;
                }
            },
            // Code TOTP depuis un document de premier niveau : les deux origines
            // coïncident, comme pour `remplir`.
            "code" => match (morceaux.next(), morceaux.next()) {
                (Some(origine), Some(id)) => Request::TotpCode(TotpArgs {
                    id: id.to_owned(),
                    origin: origine.to_owned(),
                    top_origin: origine.to_owned(),
                }),
                _ => {
                    imprimer("ERR usage : code <origine> <id>");
                    continue;
                }
            },
            // Code TOTP depuis une iframe : les deux origines sont dictées
            // séparément, pour éprouver le point 4 sur ce message-ci.
            "code-cadre" => match (morceaux.next(), morceaux.next(), morceaux.next()) {
                (Some(cadre), Some(sommet), Some(id)) => Request::TotpCode(TotpArgs {
                    id: id.to_owned(),
                    origin: cadre.to_owned(),
                    top_origin: sommet.to_owned(),
                }),
                _ => {
                    imprimer("ERR usage : code-cadre <origine-cadre> <origine-sommet> <id>");
                    continue;
                }
            },
            // **La forme exacte qu'émettait tout client avant ce jalon.** Un
            // client de classe `Browser` qui ne déclare aucune origine doit être
            // refusé ; c'est le défaut que ce message existe pour fermer, et le
            // seul moyen de le vérifier est de pouvoir encore l'émettre.
            "code-sans-origine" => match morceaux.next() {
                Some(id) => Request::TotpCode(TotpArgs::without_origin(id.to_owned())),
                None => {
                    imprimer("ERR usage : code-sans-origine <id>");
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

/// Rend une réponse en une ligne.
///
/// **Le mot de passe obtenu n'est imprimé que sous forme de longueur**, et le
/// code TOTP de même. Cette sonde sert à démontrer qu'un secret a été servi ou
/// refusé, pas à l'afficher sur une sortie que quelqu'un recopiera dans un
/// rapport ou qu'un journal de terminal conservera. La longueur suffit à
/// distinguer « servi » de « servi avec autre chose ».
///
/// Un code à usage unique **est** un secret, et c'est tout le sujet de ce jalon :
/// c'est lui, et non la graine, qui sert à se connecter. Il a donc sa propre
/// branche ici plutôt que de tomber dans le `Debug` générique du bas, qui
/// l'imprimerait en clair.
fn rendre(reponse: &Response) -> String {
    match reponse {
        Response::Totp(totp) => format!(
            "CODE longueur={} secondes_restantes={}",
            totp.code.chars().count(),
            totp.seconds_remaining
        ),
        Response::Secret(secret) => format!(
            "REMPLI champ={:?} utilisateur={} longueur_mot_de_passe={}",
            secret.field,
            secret.username.as_deref().unwrap_or("(aucun)"),
            secret.value.len()
        ),
        Response::Entries(entrees) => {
            let mut sortie = format!("ENTRIES n={}", entrees.len());
            for entree in entrees {
                sortie.push_str(&format!(
                    "\n  {} titre={} utilisateur={} urls={:?}",
                    entree.id,
                    entree.title,
                    entree.username.as_deref().unwrap_or("(aucun)"),
                    entree.urls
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
