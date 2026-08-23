//! `sidvault-testclient` — client de test du protocole `sidvault-proto`.
//!
//! **N'existe qu'en mode développement** (`docs/j2a-spec.md` §4.2.1, §9.1) :
//! ce n'est pas un composant du produit, il n'est jamais installé, et son
//! seul rôle est de rendre le scénario de bout en bout du jalon J2a
//! vérifiable par un vrai processus de classe `Terminal` sans passer par
//! l'invite masquée du CLI, que `sidvault` refuse d'alimenter autrement que
//! depuis un vrai terminal (`docs/j2a-spec.md` §6.1, §9.1).
//!
//! Pilotage : le chemin du pipe en premier argument, puis un script de
//! commandes texte, une par ligne, lu sur l'entrée standard. Chaque ligne
//! produit exactement une ligne de sortie sur la sortie standard, imprimée
//! aussitôt la réponse reçue — plus, de façon asynchrone, une ligne
//! `EVENT <état>` chaque fois que l'agent diffuse `StateChanged`
//! (`docs/j2a-spec.md` §5.2.1), imprimée dès qu'elle traverse le fil, avant
//! la réponse à la requête en cours si les deux arrivent entremêlées.
//!
//! Commandes reconnues (un seul jeu, séparé par des espaces) :
//! `status`, `unlock <mot-de-passe> <fichier-cle-hex|->`, `lock`, `list`,
//! `list-keyslots`, `reveal <id> <password|note|totp>`, `totp <id>`,
//! `generate-password <longueur>`, `generate-passphrase <nb-mots>`,
//! `create <titre> <mot-de-passe>`, `update <id> <titre> <mot-de-passe>`,
//! `delete <id>`, `quit`.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, Read, Write};

use data_encoding::HEXLOWER;
use sidvault_proto::codec::{encode_frame, DecodedFrame, FrameDecoder, EVENT_CORRELATION_ID};
use sidvault_proto::message::{
    DeleteArgs, EntryDraft, EntrySecretDraft, GeneratePassphraseArgs, GeneratePasswordArgs,
    HelloArgs, ListArgs, RevealArgs, RevealReason, TotpArgs, UnlockArgs,
};
use sidvault_proto::response::{EntryKindWire, SecretField};
use sidvault_proto::{Event, Request, Response, SecretBlob, SecretText, PROTOCOL_VERSION};

struct Client {
    fichier: File,
    decodeur: FrameDecoder,
    prochain_id: u64,
}

impl Client {
    fn connect(chemin: &str) -> std::io::Result<Self> {
        let fichier = OpenOptions::new().read(true).write(true).open(chemin)?;
        Ok(Self {
            fichier,
            decodeur: FrameDecoder::new(),
            prochain_id: 1,
        })
    }

    fn lire_une_trame(&mut self) -> std::io::Result<DecodedFrame> {
        loop {
            if let Some(trame) = self.decodeur.try_decode().map_err(|e| {
                std::io::Error::other(format!("trame invalide reçue de l'agent : {e:?}"))
            })? {
                return Ok(trame);
            }
            let mut tampon = [0u8; 4096];
            let n = self.fichier.read(&mut tampon)?;
            if n == 0 {
                return Err(std::io::Error::other("l'agent a fermé la connexion"));
            }
            self.decodeur.feed(&tampon[..n]);
        }
    }

    /// Envoie une requête et attend sa réponse corrélée, en imprimant
    /// aussitôt toute trame d'événement rencontrée en chemin.
    fn call(&mut self, request: &Request) -> std::io::Result<Response> {
        let id = self.prochain_id;
        self.prochain_id += 1;
        let corps = request
            .encode()
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        let trame =
            encode_frame(id, &corps).map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        self.fichier.write_all(&trame)?;

        loop {
            let recue = self.lire_une_trame()?;
            if recue.correlation_id == EVENT_CORRELATION_ID {
                if let Ok(Event::StateChanged { state }) = Event::decode(&recue.body) {
                    println!("EVENT {state}");
                    let _ = std::io::stdout().flush();
                }
                continue;
            }
            if recue.correlation_id != id {
                continue; // Ne devrait pas arriver sans pipelining, ignoré par prudence.
            }
            return Response::decode(&recue.body)
                .map_err(|e| std::io::Error::other(format!("{e:?}")));
        }
    }

    fn hello(&mut self) -> std::io::Result<()> {
        let reponse = self.call(&Request::Hello(HelloArgs {
            protocol_version: PROTOCOL_VERSION,
        }))?;
        match reponse {
            Response::Hello(info) => {
                println!(
                    "HELLO ok version={} agent={}",
                    info.protocol_version, info.agent_version
                );
                Ok(())
            }
            autre => Err(std::io::Error::other(format!(
                "réponse inattendue à Hello : {autre:?}"
            ))),
        }
    }
}

fn hex_or_dash(texte: &str) -> Vec<u8> {
    if texte == "-" {
        Vec::new()
    } else {
        HEXLOWER.decode(texte.as_bytes()).unwrap_or_default()
    }
}

fn traiter_ligne(client: &mut Client, ligne: &str) -> std::io::Result<bool> {
    let mots: Vec<&str> = ligne.split_whitespace().collect();
    let Some(&commande) = mots.first() else {
        return Ok(true);
    };

    let reponse = match commande {
        "quit" | "exit" => return Ok(false),

        "status" => client.call(&Request::Status)?,

        "lock" => client.call(&Request::Lock)?,

        "unlock" => {
            let mdp = mots.get(1).copied().unwrap_or("");
            let keyfile = mots.get(2).copied().unwrap_or("-");
            client.call(&Request::Unlock(UnlockArgs {
                master_password: SecretText::new(mdp.to_owned()),
                keyfile: SecretBlob::new(hex_or_dash(keyfile)),
            }))?
        }

        "list" => client.call(&Request::ListEntries(ListArgs {
            folder: None,
            tag: None,
            search: None,
            // Ce client outil sert à parler à l'agent depuis n'importe quelle
            // classe passée en ligne de commande ; ne pas déclarer d'origine
            // reste correct dans tous les cas, `Browser` compris.
            origin: String::new(),
        }))?,

        "list-keyslots" => client.call(&Request::ListKeyslots)?,

        "reveal" => {
            let id = mots.get(1).copied().unwrap_or("").to_owned();
            let champ = match mots.get(2).copied().unwrap_or("password") {
                "note" => SecretField::Note,
                "totp" => SecretField::TotpSeed,
                _ => SecretField::Password,
            };
            client.call(&Request::RevealSecret(RevealArgs {
                id,
                field: champ,
                reason: RevealReason::ManualFallback,
            }))?
        }

        "totp" => {
            let id = mots.get(1).copied().unwrap_or("").to_owned();
            // Sans origine : ce client est de classe `Terminal`, et l'agent
            // **refuse** qu'une classe sans page en déclare une
            // (`docs/j2a-spec.md` §5.2).
            client.call(&Request::TotpCode(TotpArgs::without_origin(id)))?
        }

        "generate-password" => {
            let longueur: u32 = mots.get(1).and_then(|s| s.parse().ok()).unwrap_or(20);
            client.call(&Request::GeneratePassword(GeneratePasswordArgs {
                length: longueur,
                lowercase: true,
                uppercase: true,
                digits: true,
                symbols: true,
                exclude_ambiguous: false,
            }))?
        }

        "generate-passphrase" => {
            let mots_n: u32 = mots.get(1).and_then(|s| s.parse().ok()).unwrap_or(6);
            client.call(&Request::GeneratePassphrase(GeneratePassphraseArgs {
                word_count: mots_n,
                separator: '-',
                capitalize: false,
                append_digit: false,
            }))?
        }

        "create" => {
            let titre = mots.get(1).copied().unwrap_or("Sans titre").to_owned();
            let mdp = mots.get(2).copied().unwrap_or("").to_owned();
            client.call(&Request::CreateEntry(EntryDraft {
                id: None,
                kind: EntryKindWire::Login,
                title: titre,
                username: None,
                urls: Vec::new(),
                folder: None,
                tags: Vec::new(),
                secret: EntrySecretDraft {
                    password: Some(SecretText::new(mdp)),
                    note: None,
                    totp: None,
                },
            }))?
        }

        "update" => {
            let id = mots.get(1).copied().unwrap_or("").to_owned();
            let titre = mots.get(2).copied().unwrap_or("Sans titre").to_owned();
            let mdp = mots.get(3).copied().unwrap_or("").to_owned();
            client.call(&Request::UpdateEntry(EntryDraft {
                id: Some(id),
                kind: EntryKindWire::Login,
                title: titre,
                username: None,
                urls: Vec::new(),
                folder: None,
                tags: Vec::new(),
                secret: EntrySecretDraft {
                    password: Some(SecretText::new(mdp)),
                    note: None,
                    totp: None,
                },
            }))?
        }

        "delete" => {
            let id = mots.get(1).copied().unwrap_or("").to_owned();
            client.call(&Request::DeleteEntry(DeleteArgs { id }))?
        }

        inconnue => {
            println!("ERR commande inconnue : {inconnue}");
            let _ = std::io::stdout().flush();
            return Ok(true);
        }
    };

    imprimer_reponse(&reponse);
    let _ = std::io::stdout().flush();
    Ok(true)
}

fn imprimer_reponse(reponse: &Response) {
    match reponse {
        Response::Ok => println!("OK"),
        Response::Unlocked => println!("UNLOCKED"),
        Response::Status(info) => {
            println!(
                "STATUS state={} vault_present={} manifest_mode={:?} protocol_version={}",
                info.state, info.vault_present, info.manifest_mode, info.protocol_version
            );
        }
        Response::Entries(entries) => {
            let ids: Vec<&str> = entries.iter().map(|e| e.id.as_str()).collect();
            println!("ENTRIES n={} ids={}", entries.len(), ids.join(","));
        }
        Response::Keyslots(slots) => println!("KEYSLOTS n={}", slots.len()),
        Response::Secret(secret) => println!("SECRET {}", secret.value.expose()),
        Response::Totp(totp) => println!("TOTP {} {}", totp.code, totp.seconds_remaining),
        Response::Generated(valeur) => println!("GENERATED {}", valeur.expose()),
        Response::EntrySaved { id } => println!("SAVED id={id}"),
        Response::Error(erreur) => println!("ERROR {erreur:?}"),
        Response::Hello(_) => println!("HELLO (inattendu hors poignée de main)"),
    }
}

fn main() -> std::process::ExitCode {
    let chemin = match std::env::args().nth(1) {
        Some(c) => c,
        None => {
            eprintln!("usage : sidvault-testclient <chemin-du-pipe>");
            return std::process::ExitCode::FAILURE;
        }
    };

    let mut client = match Client::connect(&chemin) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("connexion échouée : {e}");
            return std::process::ExitCode::FAILURE;
        }
    };

    if let Err(e) = client.hello() {
        eprintln!("poignée de main échouée : {e}");
        return std::process::ExitCode::FAILURE;
    }

    let stdin = std::io::stdin();
    for ligne in stdin.lock().lines() {
        let ligne = match ligne {
            Ok(l) => l,
            Err(_) => break,
        };
        if ligne.trim().is_empty() {
            continue;
        }
        match traiter_ligne(&mut client, ligne.trim()) {
            Ok(true) => {}
            Ok(false) => break,
            Err(e) => {
                eprintln!("erreur : {e}");
                return std::process::ExitCode::FAILURE;
            }
        }
    }

    std::process::ExitCode::SUCCESS
}
