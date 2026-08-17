//! Tests du dispatch sur un flux en mémoire (`docs/j2a-spec.md` §8.1).
//!
//! Isole la logique d'autorisation et de règles de divulgation de secrets du
//! transport réel : ces tests exercent `sidvault_agent::dispatch::run_connection`
//! sur `tokio::io::duplex`, sans pipe nommé ni processus.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use sidvault_agent::actor::{self, ActorConfig};
use sidvault_agent::clock::TestClock;
use sidvault_agent::idle::{IdleSource, TestIdleSource};
use sidvault_agent::store::VaultPaths;
use sidvault_agent::unlock_prompt::{
    ActorUnlockAttempt, AttemptOutcome, PromptOutcome, PromptRequest, PromptSettings, UnlockPrompt,
    UnlockWindow,
};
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

/// Fenêtre de déverrouillage feinte : referme aussitôt, comme si
/// l'utilisateur avait annulé. Suffit à toutes les connexions qui ne
/// s'intéressent pas à la fenêtre.
struct FenetreAnnulee;

impl UnlockWindow for FenetreAnnulee {
    fn show_modal(&self, _request: PromptRequest) -> PromptOutcome {
        PromptOutcome::Cancelled
    }
}

/// Fenêtre feinte qui « saisit » un mot de passe et un fichier-clé, une fois
/// autorisée à valider.
///
/// C'est le seul endroit de ces tests où des identifiants sont fournis à la
/// fenêtre : ils y entrent par le même chemin que la saisie réelle
/// (`UnlockAttempt`), jamais par une trame du protocole — ce qui est
/// exactement la propriété que `docs/design.md` §7.1 exige.
struct FenetreQuiSaisit {
    mot_de_passe: String,
    fichier_cle: Vec<u8>,
    ouvertures: Arc<AtomicU32>,
    /// Signale que la fenêtre est ouverte.
    ouverte: std::sync::mpsc::Sender<()>,
    /// Attend avant de valider, pour que le test observe la fenêtre ouverte.
    feu_vert: std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    /// Signale qu'un **second** demandeur a rejoint la session en cours, la
    /// reprise de premier plan étant précisément ce que l'agent déclenche dans
    /// ce cas. Sans ce signal, un test qui donne le feu vert juste après avoir
    /// écrit la seconde demande court une vraie course : si le feu vert gagne,
    /// la première fenêtre se ferme, la session se vide, et la seconde demande
    /// ouvre légitimement une nouvelle fenêtre — le test échoue alors sur un
    /// comportement correct.
    rejointe: std::sync::Mutex<Option<std::sync::mpsc::Sender<()>>>,
}

impl UnlockWindow for FenetreQuiSaisit {
    fn show_modal(&self, request: PromptRequest) -> PromptOutcome {
        self.ouvertures.fetch_add(1, Ordering::SeqCst);
        if let Some(tx) = self.rejointe.lock().unwrap().take() {
            request.focus.install(Box::new(move || {
                let _ = tx.send(());
            }));
        }
        let _ = self.ouverte.send(());
        if let Some(rx) = self.feu_vert.lock().unwrap().take() {
            let _ = rx.recv();
        }
        match request
            .attempt
            .try_unlock(&self.mot_de_passe, &self.fichier_cle)
        {
            AttemptOutcome::Unlocked => PromptOutcome::Unlocked,
            // Identifiants refusés comme temporisation en cours : dans les deux
            // cas le coffre reste fermé, et c'est tout ce que cette fenêtre
            // feinte a à en dire.
            AttemptOutcome::Refused { .. } | AttemptOutcome::Throttled { .. } => {
                PromptOutcome::Cancelled
            }
        }
    }
}

fn prompt_avec(fenetre: Arc<dyn UnlockWindow>, actor: &actor::ActorHandle) -> Arc<UnlockPrompt> {
    UnlockPrompt::new(
        fenetre,
        Arc::new(ActorUnlockAttempt::new(
            actor.clone(),
            tokio::runtime::Handle::current(),
        )),
        PromptSettings {
            keyfile_default: std::path::PathBuf::from(r"C:\rien\vault.keyfile"),
            inactivity_timeout: Duration::from_secs(30),
        },
    )
}

async fn connecter(actor: actor::ActorHandle, classe: TrustClass) -> Client {
    let prompt = prompt_avec(Arc::new(FenetreAnnulee), &actor);
    connecter_avec(actor, classe, prompt).await
}

async fn connecter_avec(
    actor: actor::ActorHandle,
    classe: TrustClass,
    prompt: Arc<UnlockPrompt>,
) -> Client {
    let (cote_client, cote_serveur) = tokio::io::duplex(8192);
    tokio::spawn(sidvault_agent::dispatch::run_connection(
        cote_serveur,
        classe,
        actor,
        prompt,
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
    let prompt = prompt_avec(Arc::new(FenetreAnnulee), &handle);
    let (mut cote_client, cote_serveur) = tokio::io::duplex(4096);
    tokio::spawn(sidvault_agent::dispatch::run_connection(
        cote_serveur,
        TrustClass::Terminal,
        handle,
        prompt,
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
    let prompt = prompt_avec(Arc::new(FenetreAnnulee), &handle);
    let (mut cote_client, cote_serveur) = tokio::io::duplex(4096);
    tokio::spawn(sidvault_agent::dispatch::run_connection(
        cote_serveur,
        TrustClass::Terminal,
        handle,
        prompt,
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
    let prompt = prompt_avec(Arc::new(FenetreAnnulee), &handle);
    let (mut cote_client, cote_serveur) = tokio::io::duplex(4096);
    tokio::spawn(sidvault_agent::dispatch::run_connection(
        cote_serveur,
        TrustClass::Terminal,
        handle,
        prompt,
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

/// Le scénario que `docs/design.md` §7.1 rend nécessaire : un client de
/// classe `Renderer`, à qui `Unlock` est refusé, obtient un coffre
/// déverrouillé en demandant la fenêtre native de l'agent — et **aucun
/// identifiant ne traverse le protocole** pour cela.
///
/// Runtime multifil, comme celui du binaire réel (`sidvault_agent::run`) : le
/// thread de la fenêtre soumet le déverrouillage à l'acteur depuis l'extérieur
/// du runtime, ce qui exige un runtime que d'autres threads puissent faire
/// avancer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn un_renderer_deverrouille_par_la_fenetre_native_sans_porter_d_identifiants() {
    let dir = tempfile::tempdir().unwrap();
    ecrire_un_coffre(&VaultPaths::at_root(dir.path().to_path_buf()));
    let handle = spawn_actor(dir.path());

    let (tx_ouverte, _rx_ouverte) = std::sync::mpsc::channel();
    let fenetre = Arc::new(FenetreQuiSaisit {
        mot_de_passe: String::from_utf8(MDP.to_vec()).unwrap(),
        fichier_cle: KEYFILE.to_vec(),
        ouvertures: Arc::new(AtomicU32::new(0)),
        ouverte: tx_ouverte,
        feu_vert: std::sync::Mutex::new(None),
        rejointe: std::sync::Mutex::new(None),
    });
    let prompt = prompt_avec(fenetre, &handle);

    let mut client = connecter_avec(handle.clone(), TrustClass::Renderer, prompt).await;

    // Ce que ce client ne peut pas faire.
    let refuse = client
        .call(&Request::Unlock(UnlockArgs {
            master_password: SecretText::new(String::from_utf8(MDP.to_vec()).unwrap()),
            keyfile: SecretBlob::new(KEYFILE.to_vec()),
        }))
        .await;
    assert_eq!(refuse, Response::Error(ErrorKind::ClientNotAllowed));

    // Ce qu'il peut faire à la place, et qui aboutit.
    assert_eq!(
        client.call(&Request::RequestUnlockWindow).await,
        Response::Unlocked
    );

    match client.call(&Request::Status).await {
        Response::Status(info) => assert_eq!(info.state, VaultState::Unlocked),
        autre => panic!("réponse inattendue : {autre:?}"),
    }

    // Il accède ensuite au coffre déverrouillé comme n'importe quel client,
    // sans avoir jamais vu le mot de passe maître.
    assert_eq!(
        client
            .call(&Request::ListEntries(ListArgs {
                folder: None,
                tag: None,
                search: None,
            }))
            .await,
        Response::Entries(Vec::new())
    );
}

/// Fenêtre refermée sans déverrouiller : le demandeur reçoit une réponse —
/// jamais une attente sans fin — et l'état n'a pas bougé.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn une_fenetre_annulee_repond_au_demandeur_sans_deverrouiller() {
    let dir = tempfile::tempdir().unwrap();
    ecrire_un_coffre(&VaultPaths::at_root(dir.path().to_path_buf()));
    let handle = spawn_actor(dir.path());
    let mut client = connecter(handle.clone(), TrustClass::Browser).await;

    assert_eq!(
        client.call(&Request::RequestUnlockWindow).await,
        Response::Error(ErrorKind::VaultLocked)
    );
    match client.call(&Request::Status).await {
        Response::Status(info) => assert_eq!(info.state, VaultState::Locked),
        autre => panic!("réponse inattendue : {autre:?}"),
    }
}

/// Deux demandes concurrentes : une seule fenêtre, les deux demandeurs
/// servis — et, pendant que la fenêtre est ouverte, un **troisième** client
/// continue d'être servi normalement, ce qui est la preuve que l'attente n'a
/// lieu ni dans l'acteur ni dans le serveur de pipe.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn une_seconde_demande_ne_cree_pas_de_seconde_fenetre_et_les_autres_clients_sont_servis() {
    let dir = tempfile::tempdir().unwrap();
    ecrire_un_coffre(&VaultPaths::at_root(dir.path().to_path_buf()));
    let handle = spawn_actor(dir.path());

    let ouvertures = Arc::new(AtomicU32::new(0));
    let (tx_ouverte, rx_ouverte) = std::sync::mpsc::channel();
    let (tx_feu_vert, rx_feu_vert) = std::sync::mpsc::channel();
    let (tx_rejointe, rx_rejointe) = std::sync::mpsc::channel();
    let fenetre = Arc::new(FenetreQuiSaisit {
        mot_de_passe: String::from_utf8(MDP.to_vec()).unwrap(),
        fichier_cle: KEYFILE.to_vec(),
        ouvertures: Arc::clone(&ouvertures),
        ouverte: tx_ouverte,
        feu_vert: std::sync::Mutex::new(Some(rx_feu_vert)),
        rejointe: std::sync::Mutex::new(Some(tx_rejointe)),
    });
    let prompt = prompt_avec(fenetre, &handle);

    let mut premier =
        connecter_avec(handle.clone(), TrustClass::Renderer, Arc::clone(&prompt)).await;
    let mut second = connecter_avec(handle.clone(), TrustClass::Browser, Arc::clone(&prompt)).await;
    let mut spectateur =
        connecter_avec(handle.clone(), TrustClass::Terminal, Arc::clone(&prompt)).await;

    // Le premier demande la fenêtre et attend : sa réponse ne viendra qu'à la
    // fermeture.
    let corps = Request::RequestUnlockWindow.encode().unwrap();
    let id_premier = premier.prochain_id;
    premier.prochain_id += 1;
    premier
        .flux
        .write_all(&encode_frame(id_premier, &corps).unwrap())
        .await
        .unwrap();

    // Attend l'ouverture effective de la fenêtre.
    tokio::task::spawn_blocking(move || rx_ouverte.recv())
        .await
        .unwrap()
        .expect("la fenêtre devait s'ouvrir");

    // Un autre client est servi normalement pendant ce temps.
    match spectateur.call(&Request::Status).await {
        Response::Status(info) => assert_eq!(info.state, VaultState::Locked),
        autre => panic!("réponse inattendue : {autre:?}"),
    }

    // Le second demandeur rejoint la fenêtre existante.
    let id_second = second.prochain_id;
    second.prochain_id += 1;
    second
        .flux
        .write_all(&encode_frame(id_second, &corps).unwrap())
        .await
        .unwrap();

    // Attend que l'agent ait effectivement rattaché ce second demandeur à la
    // session en cours — c'est la reprise de premier plan qui le prouve. Donner
    // le feu vert avant reviendrait à laisser la première fenêtre se fermer et
    // la seconde demande en ouvrir une nouvelle, ce qui est correct mais n'est
    // pas ce que ce test mesure.
    tokio::task::spawn_blocking(move || rx_rejointe.recv())
        .await
        .unwrap()
        .expect("le second demandeur devait rejoindre la fenêtre existante");

    // Laisse la fenêtre valider, puis vérifie les deux réponses.
    let _ = tx_feu_vert.send(());
    assert_eq!(
        premier.attendre_reponse(id_premier).await,
        Response::Unlocked
    );
    assert_eq!(second.attendre_reponse(id_second).await, Response::Unlocked);
    assert_eq!(
        ouvertures.load(Ordering::SeqCst),
        1,
        "une seconde fenêtre a été ouverte"
    );
}

/// Sur un coffre déjà déverrouillé, la demande est idempotente et n'ouvre
/// aucune fenêtre ; sans coffre, elle est refusée pour cette raison-là.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn la_demande_de_fenetre_suit_la_table_d_etat_du_protocole() {
    let dir = tempfile::tempdir().unwrap();
    ecrire_un_coffre(&VaultPaths::at_root(dir.path().to_path_buf()));
    let handle = spawn_actor(dir.path());

    let ouvertures = Arc::new(AtomicU32::new(0));
    let (tx_ouverte, _rx) = std::sync::mpsc::channel();
    let fenetre = Arc::new(FenetreQuiSaisit {
        mot_de_passe: "peu importe".to_owned(),
        fichier_cle: Vec::new(),
        ouvertures: Arc::clone(&ouvertures),
        ouverte: tx_ouverte,
        feu_vert: std::sync::Mutex::new(None),
        rejointe: std::sync::Mutex::new(None),
    });
    let prompt = prompt_avec(fenetre, &handle);

    let mut terminal =
        connecter_avec(handle.clone(), TrustClass::Terminal, Arc::clone(&prompt)).await;
    assert_eq!(
        terminal
            .call(&Request::Unlock(UnlockArgs {
                master_password: SecretText::new(String::from_utf8(MDP.to_vec()).unwrap()),
                keyfile: SecretBlob::new(KEYFILE.to_vec()),
            }))
            .await,
        Response::Unlocked
    );
    let mut renderer = connecter_avec(handle, TrustClass::Renderer, prompt).await;
    assert_eq!(
        renderer.call(&Request::RequestUnlockWindow).await,
        Response::Unlocked
    );
    assert_eq!(
        ouvertures.load(Ordering::SeqCst),
        0,
        "aucune fenêtre n'avait à s'ouvrir sur un coffre déjà déverrouillé"
    );

    // Aucun coffre du tout.
    let vide = tempfile::tempdir().unwrap();
    let sans_coffre = spawn_actor(vide.path());
    let mut client = connecter(sans_coffre, TrustClass::Renderer).await;
    assert_eq!(
        client.call(&Request::RequestUnlockWindow).await,
        Response::Error(ErrorKind::NoVault)
    );
}

// ---------------------------------------------------------------------------
// `FillCredential` : la moitié protocolaire du remplissage automatique.
//
// Les règles d'origine elles-mêmes sont exhaustivement testées, tableau
// adverse compris, dans `sidvault_agent::origin`. Ce qui est vérifié ici est
// l'autre moitié : que la table d'autorisation, l'ordre des contrôles et la
// forme de la réponse tiennent à travers un vrai dispatch, sur un vrai coffre
// déverrouillé.
// ---------------------------------------------------------------------------

/// Déverrouille par un client `Terminal` et crée une entrée portant `urls`.
/// Rend l'identifiant de l'entrée créée.
async fn preparer_une_entree(
    handle: &actor::ActorHandle,
    urls: &[&str],
    username: Option<&str>,
    password: &str,
) -> String {
    let mut terminal = connecter(handle.clone(), TrustClass::Terminal).await;
    assert_eq!(
        terminal
            .call(&Request::Unlock(UnlockArgs {
                master_password: SecretText::new(String::from_utf8(MDP.to_vec()).unwrap()),
                keyfile: SecretBlob::new(KEYFILE.to_vec()),
            }))
            .await,
        Response::Unlocked
    );

    let sauvegarde = terminal
        .call(&Request::CreateEntry(EntryDraft {
            id: None,
            kind: EntryKindWire::Login,
            title: "GitHub".to_owned(),
            username: username.map(|u| u.to_owned()),
            urls: urls.iter().map(|u| (*u).to_owned()).collect(),
            folder: None,
            tags: Vec::new(),
            secret: EntrySecretDraft {
                password: Some(SecretText::new(password.to_owned())),
                note: None,
                totp: None,
            },
        }))
        .await;
    match sauvegarde {
        Response::EntrySaved { id } => id,
        autre => panic!("réponse inattendue à la création : {autre:?}"),
    }
}

/// Demande de remplissage depuis un document de **premier niveau** : le cadre
/// porteur du formulaire est la page elle-même, donc les deux origines
/// coïncident. C'est le cas de toutes les lignes de ce fichier qui n'évoquent
/// pas d'iframe.
fn remplir(origine: &str, id: &str) -> Request {
    remplir_en_cadre(origine, origine, id)
}

/// Demande de remplissage depuis un cadre distinct du document de premier
/// niveau (`docs/design.md` §6.2 point 4).
fn remplir_en_cadre(cadre: &str, sommet: &str, id: &str) -> Request {
    Request::FillCredential(sidvault_proto::message::FillArgs {
        origin: cadre.to_owned(),
        id: id.to_owned(),
        top_origin: sommet.to_owned(),
    })
}

/// Le cœur du compromis, de bout en bout : la classe `Browser` **ne peut pas**
/// révéler un secret nominativement, mais **peut** obtenir un identifiant pour
/// l'origine exacte de son entrée — et rien d'autre.
#[tokio::test]
async fn un_navigateur_ne_revele_rien_mais_remplit_sur_la_bonne_origine() {
    let dir = tempfile::tempdir().unwrap();
    ecrire_un_coffre(&VaultPaths::at_root(dir.path().to_path_buf()));
    let handle = spawn_actor(dir.path());
    let id = preparer_une_entree(
        &handle,
        &["https://github.com/login"],
        Some("moi"),
        "s3cr3t-de-test",
    )
    .await;

    let mut navigateur = connecter(handle.clone(), TrustClass::Browser).await;

    // Refusé avant même le décodage des champs : la table d'autorisation seule.
    assert_eq!(
        navigateur
            .call(&Request::RevealSecret(RevealArgs {
                id: id.clone(),
                field: SecretField::Password,
                reason: RevealReason::Autofill,
            }))
            .await,
        Response::Error(ErrorKind::ClientNotAllowed)
    );

    match navigateur.call(&remplir("https://github.com", &id)).await {
        Response::Secret(secret) => {
            assert_eq!(secret.field, SecretField::Password);
            assert_eq!(secret.value.expose(), "s3cr3t-de-test");
            assert_eq!(secret.username.as_deref(), Some("moi"));
        }
        autre => panic!("réponse inattendue : {autre:?}"),
    }
}

/// Les classes qui n'ont pas de page n'ont pas d'origine à déclarer, et le
/// message leur est donc fermé — avant tout décodage de ses champs.
#[tokio::test]
async fn un_terminal_et_un_renderer_ne_peuvent_pas_remplir() {
    let dir = tempfile::tempdir().unwrap();
    ecrire_un_coffre(&VaultPaths::at_root(dir.path().to_path_buf()));
    let handle = spawn_actor(dir.path());
    let id = preparer_une_entree(&handle, &["https://github.com"], None, "s3cr3t").await;

    for classe in [TrustClass::Terminal, TrustClass::Renderer] {
        let mut client = connecter(handle.clone(), classe).await;
        assert_eq!(
            client.call(&remplir("https://github.com", &id)).await,
            Response::Error(ErrorKind::ClientNotAllowed),
            "{classe:?} a pu demander un remplissage"
        );
    }
}

/// Le tableau adverse, rejoué à travers le dispatch réel : chaque origine
/// contrôlée par l'attaquant doit recevoir un refus, et **le même** refus, sans
/// jamais qu'un secret ne traverse le fil.
#[tokio::test]
async fn aucune_origine_hostile_n_obtient_d_identifiant_par_le_fil() {
    let dir = tempfile::tempdir().unwrap();
    ecrire_un_coffre(&VaultPaths::at_root(dir.path().to_path_buf()));
    let handle = spawn_actor(dir.path());
    let id = preparer_une_entree(&handle, &["https://github.com"], Some("moi"), "s3cr3t").await;

    let mut navigateur = connecter(handle.clone(), TrustClass::Browser).await;
    for hostile in [
        "https://evil-github.com",
        "https://github.com.evil.net",
        "https://login.github.com",
        "http://github.com",
        "https://github.com@evil.net",
        "https://github.com/",
        "https://github.com:8443",
        "https://\u{0433}ithub.com",
        "github.com",
        "",
    ] {
        let reponse = navigateur.call(&remplir(hostile, &id)).await;
        assert_eq!(
            reponse,
            Response::Error(ErrorKind::ClientNotAllowed),
            "origine hostile servie ou distinguée : {hostile:?}"
        );
    }

    // La connexion reste ouverte et utilisable : un refus d'origine est une
    // décision métier, jamais une violation de transport (§5.1 point 4).
    match navigateur.call(&remplir("https://github.com", &id)).await {
        Response::Secret(secret) => assert_eq!(secret.value.expose(), "s3cr3t"),
        autre => panic!("la connexion n'a pas survécu aux refus : {autre:?}"),
    }
}

/// Une entrée sans URL ne se remplit jamais — et le refus est indistinguable de
/// celui d'une mauvaise origine.
#[tokio::test]
async fn une_entree_sans_url_ne_se_remplit_jamais() {
    let dir = tempfile::tempdir().unwrap();
    ecrire_un_coffre(&VaultPaths::at_root(dir.path().to_path_buf()));
    let handle = spawn_actor(dir.path());
    let id = preparer_une_entree(&handle, &[], Some("moi"), "s3cr3t").await;

    let mut navigateur = connecter(handle.clone(), TrustClass::Browser).await;
    assert_eq!(
        navigateur.call(&remplir("https://github.com", &id)).await,
        Response::Error(ErrorKind::ClientNotAllowed)
    );
}

/// Un remplissage sur un coffre verrouillé est refusé comme tout autre message
/// exigeant l'état déverrouillé, et ne distingue jamais « coffre absent » de
/// « coffre verrouillé ».
#[tokio::test]
async fn un_remplissage_sur_coffre_verrouille_est_refuse() {
    let dir = tempfile::tempdir().unwrap();
    ecrire_un_coffre(&VaultPaths::at_root(dir.path().to_path_buf()));
    let handle = spawn_actor(dir.path());
    let id = preparer_une_entree(&handle, &["https://github.com"], None, "s3cr3t").await;

    let mut terminal = connecter(handle.clone(), TrustClass::Terminal).await;
    assert_eq!(terminal.call(&Request::Lock).await, Response::Ok);

    let mut navigateur = connecter(handle.clone(), TrustClass::Browser).await;
    assert_eq!(
        navigateur.call(&remplir("https://github.com", &id)).await,
        Response::Error(ErrorKind::VaultLocked)
    );

    let vide = tempfile::tempdir().unwrap();
    let sans_coffre = spawn_actor(vide.path());
    let mut orphelin = connecter(sans_coffre, TrustClass::Browser).await;
    assert_eq!(
        orphelin.call(&remplir("https://github.com", &id)).await,
        Response::Error(ErrorKind::VaultLocked)
    );
}

/// Un identifiant inconnu rend `EntryNotFound`, jamais un refus d'origine :
/// c'est le seul endroit où les deux se distinguent, et la distinction
/// n'apprend rien qu'un `ListEntries` — ouvert à `Browser` — ne dise déjà.
#[tokio::test]
async fn un_identifiant_inconnu_se_distingue_d_un_refus_d_origine() {
    let dir = tempfile::tempdir().unwrap();
    ecrire_un_coffre(&VaultPaths::at_root(dir.path().to_path_buf()));
    let handle = spawn_actor(dir.path());
    let _ = preparer_une_entree(&handle, &["https://github.com"], None, "s3cr3t").await;

    let mut navigateur = connecter(handle.clone(), TrustClass::Browser).await;
    for inconnu in ["00000000000000000000000000000000", "pas-un-identifiant", ""] {
        assert_eq!(
            navigateur
                .call(&remplir("https://github.com", inconnu))
                .await,
            Response::Error(ErrorKind::EntryNotFound),
            "id={inconnu:?}"
        );
    }
}
