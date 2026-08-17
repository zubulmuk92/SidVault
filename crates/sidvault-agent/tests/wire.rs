//! Tests du dispatch sur un flux en mémoire (`docs/j2a-spec.md` §8.1).
//!
//! Isole la logique d'autorisation et de règles de divulgation de secrets du
//! transport réel : ces tests exercent `sidvault_agent::dispatch::run_connection`
//! sur `tokio::io::duplex`, sans pipe nommé ni processus.

use std::sync::Arc;
use std::time::Duration;

use sidvault_agent::actor::{self, ActorConfig};
use sidvault_agent::clock::TestClock;
use sidvault_agent::idle::{IdleSource, TestIdleSource};
use sidvault_agent::store::VaultPaths;
use sidvault_core::crypto::kdf::Argon2Params;
use sidvault_core::rng::TestRng;
use sidvault_core::UnlockedVault;
use sidvault_proto::codec::{encode_frame, DecodedFrame, FrameDecoder, EVENT_CORRELATION_ID};
use sidvault_proto::message::{
    EntryDraft, EntrySecretDraft, HelloArgs, ListArgs, RevealArgs, RevealReason, UnlockArgs,
};
use sidvault_proto::response::{EntryKindWire, SecretField};
use sidvault_proto::{
    ErrorKind, Event, ManifestMode, Request, Response, SecretBlob, SecretText, TrustClass,
    VaultState, PROTOCOL_VERSION,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

const MDP: &[u8] = b"mot de passe de test pour le flux en memoire";
const KEYFILE: &[u8] = &[0x33; 32];

fn params() -> Argon2Params {
    Argon2Params {
        m_kib: 8192,
        t: 1,
        p: 1,
    }
}

fn ecrire_un_coffre(paths: &VaultPaths) {
    let mut rng = TestRng::new(1);
    let (mut coffre, _) = UnlockedVault::create(MDP, KEYFILE, params(), 0, &mut rng).unwrap();
    let octets = coffre.serialize(&mut rng).unwrap();
    sidvault_agent::store::write_vault_atomically(paths, &octets, 1_700_000_000_000).unwrap();
}

struct Client {
    flux: DuplexStream,
    decodeur: FrameDecoder,
    prochain_id: u64,
}

impl Client {
    async fn lire_trame(&mut self) -> DecodedFrame {
        loop {
            if let Some(t) = self.decodeur.try_decode().unwrap() {
                return t;
            }
            let mut tampon = [0u8; 4096];
            let n = self
                .flux
                .read(&mut tampon)
                .await
                .expect("le flux ne devrait pas se fermer ici");
            assert!(n > 0, "flux fermé de façon inattendue");
            self.decodeur.feed(&tampon[..n]);
        }
    }

    /// Lit des trames jusqu'à trouver la réponse corrélée à `id`, en
    /// ignorant tout événement rencontré en chemin.
    async fn attendre_reponse(&mut self, id: u64) -> Response {
        loop {
            let trame = self.lire_trame().await;
            if trame.correlation_id == id {
                return Response::decode(&trame.body).unwrap();
            }
        }
    }

    async fn call(&mut self, request: &Request) -> Response {
        let id = self.prochain_id;
        self.prochain_id += 1;
        let corps = request.encode().unwrap();
        let trame = encode_frame(id, &corps).unwrap();
        self.flux.write_all(&trame).await.unwrap();
        self.attendre_reponse(id).await
    }

    async fn hello(&mut self) {
        let reponse = self
            .call(&Request::Hello(HelloArgs {
                protocol_version: PROTOCOL_VERSION,
            }))
            .await;
        assert!(
            matches!(reponse, Response::Hello(_)),
            "Hello a échoué : {reponse:?}"
        );
    }
}

async fn connecter(actor: actor::ActorHandle, classe: TrustClass) -> Client {
    let (cote_client, cote_serveur) = tokio::io::duplex(8192);
    tokio::spawn(sidvault_agent::dispatch::run_connection(
        cote_serveur,
        classe,
        actor,
    ));
    let mut client = Client {
        flux: cote_client,
        decodeur: FrameDecoder::new(),
        prochain_id: 1,
    };
    client.hello().await;
    client
}

fn spawn_actor(dir: &std::path::Path) -> actor::ActorHandle {
    let paths = VaultPaths::at_root(dir.to_path_buf());
    let clock: Arc<dyn sidvault_agent::clock::Clock> = Arc::new(TestClock::new(1_700_000_000_000));
    let idle: Arc<dyn IdleSource> = Arc::new(TestIdleSource::new(0));
    actor::spawn(
        ActorConfig {
            paths,
            idle_timeout_ms: 600_000,
            manifest_mode: ManifestMode::Development,
        },
        clock,
        idle,
        Duration::from_secs(3600),
    )
}

#[tokio::test]
async fn hello_avec_mauvaise_version_est_refuse_et_ferme() {
    let dir = tempfile::tempdir().unwrap();
    let handle = spawn_actor(dir.path());
    let (mut cote_client, cote_serveur) = tokio::io::duplex(4096);
    tokio::spawn(sidvault_agent::dispatch::run_connection(
        cote_serveur,
        TrustClass::Terminal,
        handle,
    ));

    let corps = Request::Hello(HelloArgs {
        protocol_version: PROTOCOL_VERSION + 1,
    })
    .encode()
    .unwrap();
    let trame = encode_frame(1, &corps).unwrap();
    cote_client.write_all(&trame).await.unwrap();

    let mut decodeur = FrameDecoder::new();
    let mut tampon = [0u8; 4096];
    let n = cote_client.read(&mut tampon).await.unwrap();
    decodeur.feed(&tampon[..n]);
    let reponse_trame = decodeur.try_decode().unwrap().unwrap();
    assert_eq!(reponse_trame.correlation_id, 1);
    assert_eq!(
        Response::decode(&reponse_trame.body).unwrap(),
        Response::Error(ErrorKind::ProtocolVersionMismatch)
    );

    // La connexion doit être fermée juste après (§5.4) : lire à nouveau
    // doit rendre EOF, pas rester bloqué indéfiniment.
    let n = cote_client.read(&mut tampon).await.unwrap();
    assert_eq!(
        n, 0,
        "la connexion aurait dû être fermée après le refus de version"
    );
}

#[tokio::test]
async fn unlock_est_refuse_a_renderer_et_browser_avant_tout_decodage_de_champ() {
    let dir = tempfile::tempdir().unwrap();
    ecrire_un_coffre(&VaultPaths::at_root(dir.path().to_path_buf()));
    let handle = spawn_actor(dir.path());

    for classe in [TrustClass::Renderer, TrustClass::Browser] {
        let mut client = connecter(handle.clone(), classe).await;
        // Charge utile délibérément invalide : si l'agent la décodait avant
        // de vérifier la classe, il répondrait `MalformedFrame` et
        // fermerait la connexion plutôt que `ClientNotAllowed` en laissant
        // la connexion ouverte.
        let mut corps_invalide = Vec::new();
        ciborium::into_writer(
            &sidvault_proto::RequestEnvelope {
                kind: sidvault_proto::RequestKind::Unlock,
                payload: vec![0xFF, 0xFF, 0xFF],
            },
            &mut corps_invalide,
        )
        .unwrap();
        let trame = encode_frame(client.prochain_id, &corps_invalide).unwrap();
        let id = client.prochain_id;
        client.prochain_id += 1;
        client.flux.write_all(&trame).await.unwrap();
        let reponse = client.attendre_reponse(id).await;
        assert_eq!(
            reponse,
            Response::Error(ErrorKind::ClientNotAllowed),
            "{classe:?}"
        );

        // La connexion doit rester ouverte : un `Status` normal doit encore
        // fonctionner sur la même connexion.
        let statut = client.call(&Request::Status).await;
        assert!(
            matches!(statut, Response::Status(_)),
            "{classe:?} : connexion fermée à tort"
        );
    }

    // `Terminal`, en revanche, peut déverrouiller.
    let mut client = connecter(handle.clone(), TrustClass::Terminal).await;
    let reponse = client
        .call(&Request::Unlock(UnlockArgs {
            master_password: SecretText::new(String::from_utf8(MDP.to_vec()).unwrap()),
            keyfile: SecretBlob::new(KEYFILE.to_vec()),
        }))
        .await;
    assert_eq!(reponse, Response::Unlocked);
}

#[tokio::test]
async fn p3_tout_message_exigeant_le_deverrouillage_repond_pareil_dans_les_etats_non_deverrouilles()
{
    let dir = tempfile::tempdir().unwrap();
    // Aucun coffre créé : état `NoVault`.
    let handle = spawn_actor(dir.path());
    let mut client = connecter(handle, TrustClass::Terminal).await;

    for requete in [
        Request::ListEntries(ListArgs {
            folder: None,
            tag: None,
            search: None,
        }),
        Request::ListKeyslots,
        Request::RevealSecret(RevealArgs {
            id: "0".repeat(32),
            field: SecretField::Password,
            reason: RevealReason::ManualFallback,
        }),
    ] {
        let reponse = client.call(&requete).await;
        assert_eq!(
            reponse,
            Response::Error(ErrorKind::VaultLocked),
            "{requete:?}"
        );
    }
}

#[tokio::test]
async fn une_trame_hors_bornes_ferme_sans_reponse() {
    let dir = tempfile::tempdir().unwrap();
    let handle = spawn_actor(dir.path());
    let (mut cote_client, cote_serveur) = tokio::io::duplex(4096);
    tokio::spawn(sidvault_agent::dispatch::run_connection(
        cote_serveur,
        TrustClass::Terminal,
        handle,
    ));

    // Longueur annoncée absurde : `docs/j2a-spec.md` §5.1 point 1 exige une
    // fermeture immédiate, sans aucune réponse.
    cote_client
        .write_all(&u32::MAX.to_le_bytes())
        .await
        .unwrap();

    let mut tampon = [0u8; 16];
    let n = cote_client.read(&mut tampon).await.unwrap();
    assert_eq!(
        n, 0,
        "une réponse a été envoyée alors qu'aucune n'était attendue"
    );
}

#[tokio::test]
async fn un_corps_indecodable_recoit_malformedframe_puis_ferme() {
    let dir = tempfile::tempdir().unwrap();
    let handle = spawn_actor(dir.path());
    let (mut cote_client, cote_serveur) = tokio::io::duplex(4096);
    tokio::spawn(sidvault_agent::dispatch::run_connection(
        cote_serveur,
        TrustClass::Terminal,
        handle,
    ));

    // Corps de longueur valide (>= 8) mais pas un `RequestEnvelope` CBOR.
    let corps = vec![0xFFu8; 20];
    let trame = encode_frame(1, &corps).unwrap();
    cote_client.write_all(&trame).await.unwrap();

    let mut decodeur = FrameDecoder::new();
    let mut tampon = [0u8; 4096];
    let n = cote_client.read(&mut tampon).await.unwrap();
    decodeur.feed(&tampon[..n]);
    let reponse_trame = decodeur.try_decode().unwrap().unwrap();
    assert_eq!(reponse_trame.correlation_id, 1);
    assert_eq!(
        Response::decode(&reponse_trame.body).unwrap(),
        Response::Error(ErrorKind::MalformedFrame)
    );

    // La connexion doit être fermée juste après (§5.1 point 2).
    let n = cote_client.read(&mut tampon).await.unwrap();
    assert_eq!(
        n, 0,
        "la connexion aurait dû être fermée après le corps indécodable"
    );
}

#[tokio::test]
async fn revelation_puis_verrouillage_puis_nouvelle_revelation_refusee() {
    let dir = tempfile::tempdir().unwrap();
    ecrire_un_coffre(&VaultPaths::at_root(dir.path().to_path_buf()));
    let handle = spawn_actor(dir.path());

    let mut client = connecter(handle.clone(), TrustClass::Terminal).await;
    assert_eq!(
        client
            .call(&Request::Unlock(UnlockArgs {
                master_password: SecretText::new(String::from_utf8(MDP.to_vec()).unwrap()),
                keyfile: SecretBlob::new(KEYFILE.to_vec()),
            }))
            .await,
        Response::Unlocked
    );

    let sauvegarde = client
        .call(&Request::CreateEntry(EntryDraft {
            id: None,
            kind: EntryKindWire::Login,
            title: "Site".to_owned(),
            username: None,
            urls: Vec::new(),
            folder: None,
            tags: Vec::new(),
            secret: EntrySecretDraft {
                password: Some(SecretText::new("secret-a-reveler".to_owned())),
                note: None,
                totp: None,
            },
        }))
        .await;
    let id = match sauvegarde {
        Response::EntrySaved { id } => id,
        autre => panic!("réponse inattendue : {autre:?}"),
    };

    let revele = client
        .call(&Request::RevealSecret(RevealArgs {
            id: id.clone(),
            field: SecretField::Password,
            reason: RevealReason::ManualFallback,
        }))
        .await;
    match revele {
        Response::Secret(s) => assert_eq!(s.value.expose(), "secret-a-reveler"),
        autre => panic!("réponse inattendue : {autre:?}"),
    }

    assert_eq!(client.call(&Request::Lock).await, Response::Ok);

    let refuse = client
        .call(&Request::RevealSecret(RevealArgs {
            id,
            field: SecretField::Password,
            reason: RevealReason::ManualFallback,
        }))
        .await;
    assert_eq!(refuse, Response::Error(ErrorKind::VaultLocked));
}

#[tokio::test]
async fn un_evenement_statechanged_est_diffuse_a_une_autre_connexion_deja_ouverte() {
    let dir = tempfile::tempdir().unwrap();
    ecrire_un_coffre(&VaultPaths::at_root(dir.path().to_path_buf()));
    let handle = spawn_actor(dir.path());

    let mut deverrouilleur = connecter(handle.clone(), TrustClass::Terminal).await;
    let mut observateur = connecter(handle.clone(), TrustClass::Renderer).await;

    assert_eq!(
        deverrouilleur
            .call(&Request::Unlock(UnlockArgs {
                master_password: SecretText::new(String::from_utf8(MDP.to_vec()).unwrap()),
                keyfile: SecretBlob::new(KEYFILE.to_vec()),
            }))
            .await,
        Response::Unlocked
    );

    // L'observateur, qui n'a rien demandé, doit recevoir l'événement : être
    // connecté suffit (`docs/j2a-spec.md` §5.2.1).
    loop {
        let trame = observateur.lire_trame().await;
        if trame.correlation_id == EVENT_CORRELATION_ID {
            assert_eq!(
                Event::decode(&trame.body).unwrap(),
                Event::StateChanged {
                    state: VaultState::Unlocked
                }
            );
            break;
        }
    }
}
