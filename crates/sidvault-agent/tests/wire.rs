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
use sidvault_proto::response::{EntryKindWire, EntrySummary, OriginMatch, SecretField};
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
            hello: None,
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
            origin: String::new(),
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
                origin: String::new(),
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
    preparer_une_entree_avec_generateur(handle, urls, username, password, None).await
}

/// Même chose, avec un générateur TOTP facultatif. `graine_base32` à `None` donne
/// une entrée sans second facteur.
async fn preparer_une_entree_avec_generateur(
    handle: &actor::ActorHandle,
    urls: &[&str],
    username: Option<&str>,
    password: &str,
    graine_base32: Option<&str>,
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
                totp: graine_base32.map(|graine| sidvault_proto::message::TotpDraft {
                    secret_base32: SecretText::new(graine.to_owned()),
                    digits: 6,
                    period_secs: 30,
                    algorithm: "sha1".to_owned(),
                }),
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

// ---------------------------------------------------------------------------
// `TotpCode` : le second facteur, soumis aux mêmes règles que le mot de passe
// (`docs/design.md` §6.2 point 6).
//
// Le message reste ouvert aux trois classes — un remplissage a besoin du code —
// mais l'agent applique à un client `Browser` le verdict d'origine qu'il
// applique déjà au remplissage, et **refuse** une origine déclarée par une
// classe qui n'a pas de page. Les règles d'origine elles-mêmes sont testées,
// tableau adverse compris, dans `sidvault_agent::origin` ; ce qui est vérifié
// ici est qu'elles s'appliquent bien à ce message-là, à travers un vrai
// dispatch, sur un vrai coffre déverrouillé.
// ---------------------------------------------------------------------------

/// Graine de test, celle du vecteur `GEZDGNBVGY3TQOJQ`.
const GRAINE: &str = "GEZDGNBVGY3TQOJQ";

/// Demande de code depuis un document de **premier niveau**.
fn code_totp(origine: &str, id: &str) -> Request {
    code_totp_en_cadre(origine, origine, id)
}

/// Demande de code depuis un cadre distinct du document de premier niveau.
fn code_totp_en_cadre(cadre: &str, sommet: &str, id: &str) -> Request {
    Request::TotpCode(sidvault_proto::message::TotpArgs {
        id: id.to_owned(),
        origin: cadre.to_owned(),
        top_origin: sommet.to_owned(),
    })
}

/// Demande de code **sans aucune origine**, telle qu'un client `Terminal` ou
/// `Renderer` la formule — et telle que tout client compilé avant ces champs
/// l'émettait.
fn code_totp_sans_origine(id: &str) -> Request {
    Request::TotpCode(sidvault_proto::message::TotpArgs::without_origin(
        id.to_owned(),
    ))
}

/// **Le tableau adverse du code TOTP**, rejoué à travers le dispatch réel : les
/// mêmes cas hostiles que le remplissage, sur le même message, avec la même
/// réponse indistinguable.
///
/// Deux cas comptent plus que les autres. Le **cadre tiers dont l'origine
/// correspond pourtant à l'entrée** est le scénario que la règle existe pour
/// couvrir. Et **l'absence d'origine** est le comportement livré jusqu'ici : ce
/// chemin rendait un code valide à qui ne déclarait rien du tout.
#[tokio::test]
async fn aucune_origine_hostile_n_obtient_de_code_totp_par_le_fil() {
    let dir = tempfile::tempdir().unwrap();
    ecrire_un_coffre(&VaultPaths::at_root(dir.path().to_path_buf()));
    let handle = spawn_actor(dir.path());
    let id = preparer_une_entree_avec_generateur(
        &handle,
        &["https://github.com/login"],
        Some("moi"),
        "s3cr3t",
        Some(GRAINE),
    )
    .await;

    let mut navigateur = connecter(handle.clone(), TrustClass::Browser).await;

    // 1. Voisinage lexical, rétrogradation de schéma, et tout ce qui n'est pas
    //    une origine : refusé, et refusé pareil.
    for hostile in [
        "https://evil-github.com",
        "https://github.com.evil.net",
        "https://login.github.com",
        "http://github.com",
        "https://github.com@evil.net",
        "https://github.com/",
        "https://github.com:8443",
        "https://github.com..",
        "https://\u{0433}ithub.com",
        "github.com",
        "",
    ] {
        assert_eq!(
            navigateur.call(&code_totp(hostile, &id)).await,
            Response::Error(ErrorKind::ClientNotAllowed),
            "origine hostile servie ou distinguée : {hostile:?}"
        );
    }

    // 2. Le cadre d'origine tierce, dans les deux sens — y compris celui où
    //    l'origine du cadre correspond parfaitement à l'entrée.
    for (cadre, sommet) in [
        ("https://github.com", "https://evil.net"),
        ("https://evil.net", "https://github.com"),
        ("https://github.com", "https://pages.github.com"),
    ] {
        assert_eq!(
            navigateur
                .call(&code_totp_en_cadre(cadre, sommet, &id))
                .await,
            Response::Error(ErrorKind::ClientNotAllowed),
            "cadre={cadre} sommet={sommet}"
        );
    }

    // 3. L'origine de premier niveau absente : refusée, jamais supposée égale à
    //    celle du cadre.
    assert_eq!(
        navigateur
            .call(&code_totp_en_cadre("https://github.com", "", &id))
            .await,
        Response::Error(ErrorKind::ClientNotAllowed)
    );

    // 4. **Aucune origine du tout.** C'est le défaut que ce jalon ferme.
    assert_eq!(
        navigateur.call(&code_totp_sans_origine(&id)).await,
        Response::Error(ErrorKind::ClientNotAllowed)
    );

    // 5. Et le cas légitime marche, sans quoi les quatre précédents ne
    //    prouveraient rien. La casse et le point final désignent le même nom
    //    DNS : ils sont servis, exactement comme pour un mot de passe.
    for legitime in [
        "https://github.com",
        "https://GitHub.CoM",
        "https://github.com.",
        "https://github.com:443",
    ] {
        match navigateur.call(&code_totp(legitime, &id)).await {
            Response::Totp(reponse) => {
                assert_eq!(reponse.code.len(), 6, "{legitime}");
                assert!(
                    reponse.code.chars().all(|c| c.is_ascii_digit()),
                    "{legitime}"
                );
            }
            autre => panic!("origine légitime refusée : {legitime:?} → {autre:?}"),
        }
    }
}

/// Une entrée **sans URL** ne rend jamais de code à un client `Browser`, et le
/// refus est indistinguable de celui d'une mauvaise origine.
///
/// C'est le cas que l'ancien comportement servait le plus volontiers : une
/// entrée créée à la main, portant un générateur et aucune URL, livrait son
/// second facteur à n'importe quelle page.
#[tokio::test]
async fn une_entree_sans_url_ne_rend_aucun_code_a_un_navigateur() {
    let dir = tempfile::tempdir().unwrap();
    ecrire_un_coffre(&VaultPaths::at_root(dir.path().to_path_buf()));
    let handle = spawn_actor(dir.path());
    let id = preparer_une_entree_avec_generateur(&handle, &[], Some("moi"), "s3cr3t", Some(GRAINE))
        .await;

    let mut navigateur = connecter(handle.clone(), TrustClass::Browser).await;
    assert_eq!(
        navigateur.call(&code_totp("https://github.com", &id)).await,
        Response::Error(ErrorKind::ClientNotAllowed)
    );

    // La même entrée, pour le propriétaire du coffre : servie. Le second facteur
    // n'est pas devenu illisible, il est devenu inaccessible **depuis une page**.
    let mut terminal = connecter(handle.clone(), TrustClass::Terminal).await;
    match terminal.call(&code_totp_sans_origine(&id)).await {
        Response::Totp(reponse) => assert_eq!(reponse.code.len(), 6),
        autre => panic!("le CLI doit obtenir ce code : {autre:?}"),
    }
}

/// Les classes qui n'ont pas de page obtiennent leur code **sans origine**, et
/// se voient refuser une origine déclarée.
///
/// Les deux moitiés comptent, et ce test les tient ensemble :
///
///  - sans origine, servi : c'est ce qui fait que `sidvault totp` et la fenêtre
///    de bureau continuent de fonctionner. Rendre les origines obligatoires pour
///    tout le monde aurait cassé les deux surfaces qui montrent le coffre à son
///    propriétaire ;
///  - avec une origine, refusé : `docs/j2a-spec.md` §5.2 tient une origine
///    déclarée par ces classes pour **interdite**, non pour facultative. Sur le
///    chemin du remplissage, l'interdiction est appliquée en fermant tout le
///    message ; ici le message doit rester ouvert, donc elle se dit à la main.
///    Ignorer l'origine plutôt que la refuser ferait d'un même champ une valeur
///    tantôt lue tantôt jetée selon le demandeur — donc une valeur qu'un
///    remaniement futur pourrait recommencer à honorer sans que rien ne le
///    signale.
#[tokio::test]
async fn un_terminal_et_un_renderer_obtiennent_un_code_sans_origine_et_jamais_avec() {
    let dir = tempfile::tempdir().unwrap();
    ecrire_un_coffre(&VaultPaths::at_root(dir.path().to_path_buf()));
    let handle = spawn_actor(dir.path());
    let id = preparer_une_entree_avec_generateur(
        &handle,
        &["https://github.com"],
        Some("moi"),
        "s3cr3t",
        Some(GRAINE),
    )
    .await;

    for classe in [TrustClass::Terminal, TrustClass::Renderer] {
        let mut client = connecter(handle.clone(), classe).await;

        match client.call(&code_totp_sans_origine(&id)).await {
            Response::Totp(reponse) => {
                assert_eq!(reponse.code.len(), 6, "{classe:?}");
                assert!(reponse.seconds_remaining <= 30, "{classe:?}");
            }
            autre => panic!("{classe:?} doit obtenir un code sans origine : {autre:?}"),
        }

        // Une origine, même **exacte**, est refusée : ces classes n'ont pas de
        // page, donc rien de vrai à déclarer.
        assert_eq!(
            client.call(&code_totp("https://github.com", &id)).await,
            Response::Error(ErrorKind::ClientNotAllowed),
            "{classe:?} a pu déclarer une origine"
        );
        // Et le sommet seul ne passe pas davantage : le contrôle porte sur les
        // deux champs, sans quoi il suffirait de n'en remplir qu'un.
        assert_eq!(
            client
                .call(&code_totp_en_cadre("", "https://github.com", &id))
                .await,
            Response::Error(ErrorKind::ClientNotAllowed),
            "{classe:?} a pu déclarer un sommet"
        );

        // La connexion survit : un refus est une décision métier, jamais une
        // violation de transport (§5.1 point 4).
        match client.call(&code_totp_sans_origine(&id)).await {
            Response::Totp(_) => {}
            autre => panic!("la connexion n'a pas survécu au refus : {autre:?}"),
        }
    }
}

/// La symétrie entière, en un seul test : ce qu'un `Browser` obtient du mot de
/// passe, il l'obtient du code — et ce qui lui est refusé pour l'un lui est
/// refusé pour l'autre, avec la même erreur.
///
/// C'est ce que `docs/design.md` §6.2 point 6 demande, énoncé comme une égalité
/// plutôt que comme deux listes : une divergence future entre les deux chemins
/// fait tomber ce test, quel que soit le sens de la divergence.
#[tokio::test]
async fn le_code_et_le_mot_de_passe_sont_accordes_et_refuses_ensemble() {
    let dir = tempfile::tempdir().unwrap();
    ecrire_un_coffre(&VaultPaths::at_root(dir.path().to_path_buf()));
    let handle = spawn_actor(dir.path());
    let id = preparer_une_entree_avec_generateur(
        &handle,
        &["https://github.com"],
        Some("moi"),
        "s3cr3t",
        Some(GRAINE),
    )
    .await;

    let mut navigateur = connecter(handle.clone(), TrustClass::Browser).await;
    for (cadre, sommet) in [
        ("https://github.com", "https://github.com"),
        ("https://github.com", "https://evil.net"),
        ("https://evil-github.com", "https://evil-github.com"),
        ("http://github.com", "http://github.com"),
        ("https://github.com", ""),
        ("", ""),
    ] {
        let remplissage = navigateur.call(&remplir_en_cadre(cadre, sommet, &id)).await;
        let code = navigateur
            .call(&code_totp_en_cadre(cadre, sommet, &id))
            .await;

        let remplissage_servi = matches!(remplissage, Response::Secret(_));
        let code_servi = matches!(code, Response::Totp(_));
        assert_eq!(
            remplissage_servi, code_servi,
            "cadre={cadre:?} sommet={sommet:?} : mot de passe servi={remplissage_servi}, \
             code servi={code_servi} — les deux chemins ont divergé"
        );
        if !remplissage_servi {
            assert_eq!(
                remplissage, code,
                "cadre={cadre:?} sommet={sommet:?} : deux refus différents"
            );
        }
    }
}

/// Un code demandé sur un coffre verrouillé est refusé comme tout message
/// exigeant l'état déverrouillé, et **avant** que la classe ou l'origine n'entre
/// en jeu : `NoVault` et `Locked` ne se distinguent jamais.
#[tokio::test]
async fn un_code_totp_sur_coffre_verrouille_est_refuse_sans_regarder_l_origine() {
    let dir = tempfile::tempdir().unwrap();
    ecrire_un_coffre(&VaultPaths::at_root(dir.path().to_path_buf()));
    let handle = spawn_actor(dir.path());
    let id = preparer_une_entree_avec_generateur(
        &handle,
        &["https://github.com"],
        None,
        "s3cr3t",
        Some(GRAINE),
    )
    .await;

    let mut terminal = connecter(handle.clone(), TrustClass::Terminal).await;
    assert_eq!(terminal.call(&Request::Lock).await, Response::Ok);

    let mut navigateur = connecter(handle.clone(), TrustClass::Browser).await;
    // Une origine hostile **et** un coffre verrouillé : c'est le verrouillage qui
    // répond, sinon un client apprendrait l'état du coffre par la forme du refus.
    assert_eq!(
        navigateur.call(&code_totp("https://evil.net", &id)).await,
        Response::Error(ErrorKind::VaultLocked)
    );
    // Et une origine déclarée par un `Terminal`, elle aussi, cède le pas.
    assert_eq!(
        terminal.call(&code_totp("https://github.com", &id)).await,
        Response::Error(ErrorKind::VaultLocked)
    );
}

/// Une entrée **sans générateur** rend `EntryNotFound` une fois l'origine
/// acceptée, jamais un refus d'origine : les deux se distinguent, et cette
/// distinction n'apprend rien qu'un `ListEntries` — ouvert à `Browser` — ne dise
/// déjà par `has_totp`.
#[tokio::test]
async fn une_entree_sans_generateur_se_distingue_d_un_refus_d_origine() {
    let dir = tempfile::tempdir().unwrap();
    ecrire_un_coffre(&VaultPaths::at_root(dir.path().to_path_buf()));
    let handle = spawn_actor(dir.path());
    let id = preparer_une_entree(&handle, &["https://github.com"], Some("moi"), "s3cr3t").await;

    let mut navigateur = connecter(handle.clone(), TrustClass::Browser).await;
    assert_eq!(
        navigateur.call(&code_totp("https://github.com", &id)).await,
        Response::Error(ErrorKind::EntryNotFound)
    );
    assert_eq!(
        navigateur.call(&code_totp("https://evil.net", &id)).await,
        Response::Error(ErrorKind::ClientNotAllowed)
    );
    // Un identifiant inconnu est traité avant toute comparaison d'origine, comme
    // pour le remplissage.
    assert_eq!(
        navigateur
            .call(&code_totp("https://github.com", "pas-un-identifiant"))
            .await,
        Response::Error(ErrorKind::EntryNotFound)
    );
}

/* ------------------------------------------------------------------ *
 * `ListEntries` : tri par origine (`docs/extension.md` §12, résolu)
 * ------------------------------------------------------------------ */

/// Crée une entrée avec dossier et étiquettes facultatifs, pour les tests de
/// tri par origine sur `ListEntries`. Déverrouille au besoin, comme
/// `preparer_une_entree_avec_generateur`, dont c'est une variante qui expose
/// en plus `folder` et `tags`.
async fn preparer_une_entree_rangee(
    handle: &actor::ActorHandle,
    titre: &str,
    urls: &[&str],
    folder: Option<&str>,
    tags: &[&str],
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
            title: titre.to_owned(),
            username: None,
            urls: urls.iter().map(|u| (*u).to_owned()).collect(),
            folder: folder.map(|f| f.to_owned()),
            tags: tags.iter().map(|t| (*t).to_owned()).collect(),
            secret: EntrySecretDraft {
                password: Some(SecretText::new("s3cr3t".to_owned())),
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

/// `ListEntries` déclarant `origine`, sans filtre `folder`/`tag`/`search`.
fn lister(origine: &str) -> Request {
    Request::ListEntries(ListArgs {
        folder: None,
        tag: None,
        search: None,
        origin: origine.to_owned(),
    })
}

fn entree_par_id<'a>(entrees: &'a [EntrySummary], id: &str) -> &'a EntrySummary {
    entrees
        .iter()
        .find(|e| e.id == id)
        .unwrap_or_else(|| panic!("entrée {id} absente du résultat : {entrees:?}"))
}

/// **Le scénario central** : un client `Browser` qui déclare une origine ne
/// reçoit que les entrées exactes et voisines, correctement étiquetées — et
/// aucune autre, alors qu'un `Terminal` ou un `Renderer` recevrait le coffre
/// entier pour le même appel sans origine (voir le test symétrique plus bas).
#[tokio::test]
async fn browser_avec_origine_declaree_ne_recoit_que_les_entrees_exactes_et_voisines() {
    let dir = tempfile::tempdir().unwrap();
    ecrire_un_coffre(&VaultPaths::at_root(dir.path().to_path_buf()));
    let handle = spawn_actor(dir.path());

    let exacte =
        preparer_une_entree_rangee(&handle, "Exemple", &["https://exemple.fr"], None, &[]).await;
    let voisine = preparer_une_entree_rangee(
        &handle,
        "Guichet",
        &["https://guichet.exemple.fr"],
        None,
        &[],
    )
    .await;
    let sans_rapport =
        preparer_une_entree_rangee(&handle, "Autre", &["https://autre.test"], None, &[]).await;

    let mut navigateur = connecter(handle.clone(), TrustClass::Browser).await;
    let entrees = match navigateur.call(&lister("https://exemple.fr")).await {
        Response::Entries(e) => e,
        autre => panic!("réponse inattendue : {autre:?}"),
    };

    assert_eq!(
        entrees.len(),
        2,
        "seules l'entrée exacte et la voisine doivent apparaître : {entrees:?}"
    );
    let ids: std::collections::BTreeSet<_> = entrees.iter().map(|e| e.id.clone()).collect();
    assert!(ids.contains(&exacte));
    assert!(ids.contains(&voisine));
    assert!(!ids.contains(&sans_rapport));

    assert_eq!(
        entree_par_id(&entrees, &exacte).origin_match,
        Some(OriginMatch::Exact)
    );
    assert_eq!(
        entree_par_id(&entrees, &voisine).origin_match,
        Some(OriginMatch::Neighbor)
    );
}

/// Le tri par origine se combine avec `folder` : les deux filtres
/// s'appliquent ensemble, jamais l'un au détriment de l'autre.
#[tokio::test]
async fn le_tri_par_origine_compose_avec_les_filtres_existants() {
    let dir = tempfile::tempdir().unwrap();
    ecrire_un_coffre(&VaultPaths::at_root(dir.path().to_path_buf()));
    let handle = spawn_actor(dir.path());

    let dans_le_dossier = preparer_une_entree_rangee(
        &handle,
        "Banque pro",
        &["https://exemple.fr"],
        Some("Finance"),
        &[],
    )
    .await;
    let hors_dossier = preparer_une_entree_rangee(
        &handle,
        "Banque perso",
        &["https://exemple.fr"],
        Some("Perso"),
        &[],
    )
    .await;

    let mut navigateur = connecter(handle.clone(), TrustClass::Browser).await;
    let entrees = match navigateur
        .call(&Request::ListEntries(ListArgs {
            folder: Some("Finance".to_owned()),
            tag: None,
            search: None,
            origin: "https://exemple.fr".to_owned(),
        }))
        .await
    {
        Response::Entries(e) => e,
        autre => panic!("réponse inattendue : {autre:?}"),
    };

    assert_eq!(entrees.len(), 1, "{entrees:?}");
    assert_eq!(entrees[0].id, dans_le_dossier);
    let _ = hors_dossier;
}

/// Une classe qui n'a pas de page — `Terminal`, `Renderer` — est refusée dès
/// qu'elle déclare une origine sur `ListEntries`, comme pour `TotpCode`. La
/// même origine, envoyée par `Browser`, est en revanche servie.
#[tokio::test]
async fn list_entries_refuse_une_origine_declaree_par_terminal_ou_renderer() {
    let dir = tempfile::tempdir().unwrap();
    ecrire_un_coffre(&VaultPaths::at_root(dir.path().to_path_buf()));
    let handle = spawn_actor(dir.path());
    preparer_une_entree_rangee(&handle, "Exemple", &["https://exemple.fr"], None, &[]).await;

    for classe in [TrustClass::Terminal, TrustClass::Renderer] {
        let mut client = connecter(handle.clone(), classe).await;
        assert_eq!(
            client.call(&lister("https://exemple.fr")).await,
            Response::Error(ErrorKind::ClientNotAllowed),
            "{classe:?}"
        );
    }

    let mut navigateur = connecter(handle.clone(), TrustClass::Browser).await;
    assert!(matches!(
        navigateur.call(&lister("https://exemple.fr")).await,
        Response::Entries(_)
    ));
}

/// Sans origine déclarée, `ListEntries` reste **exactement** le comportement
/// livré jusqu'ici, pour les trois classes : le coffre entier, et
/// `origin_match` toujours `None`.
#[tokio::test]
async fn une_origine_absente_laisse_list_entries_inchange_pour_les_trois_classes() {
    let dir = tempfile::tempdir().unwrap();
    ecrire_un_coffre(&VaultPaths::at_root(dir.path().to_path_buf()));
    let handle = spawn_actor(dir.path());
    let id = preparer_une_entree_rangee(
        &handle,
        "Exemple",
        &["https://exemple.fr", "https://autre.test"],
        None,
        &[],
    )
    .await;

    for classe in TrustClass::ALL {
        let mut client = connecter(handle.clone(), classe).await;
        let entrees = match client.call(&lister("")).await {
            Response::Entries(e) => e,
            autre => panic!("réponse inattendue pour {classe:?} : {autre:?}"),
        };
        assert_eq!(entrees.len(), 1, "{classe:?}");
        assert_eq!(entrees[0].id, id, "{classe:?}");
        assert_eq!(
            entrees[0].origin_match, None,
            "{classe:?} : jamais de rapport d'origine sans origine déclarée"
        );
    }
}

/// Une origine déclarée mais illisible ne doit **jamais** élargir le résultat
/// au coffre entier : c'est exactement le défaut que ce champ existe pour
/// fermer, et le traiter comme « aucune restriction » y reviendrait.
#[tokio::test]
async fn une_origine_illisible_ne_rend_jamais_le_coffre_entier() {
    let dir = tempfile::tempdir().unwrap();
    ecrire_un_coffre(&VaultPaths::at_root(dir.path().to_path_buf()));
    let handle = spawn_actor(dir.path());
    preparer_une_entree_rangee(&handle, "Exemple", &["https://exemple.fr"], None, &[]).await;

    let mut navigateur = connecter(handle.clone(), TrustClass::Browser).await;
    assert_eq!(
        navigateur.call(&lister("pas-une-origine")).await,
        Response::Entries(Vec::new())
    );
}

/* ------------------------------------------------------------------ *
 * `ExportVault`
 * ------------------------------------------------------------------ */

use sidvault_proto::message::ExportVaultArgs;

fn exporter(destination: &std::path::Path) -> Request {
    Request::ExportVault(ExportVaultArgs {
        destination: destination.to_string_lossy().into_owned(),
    })
}

/// Le cas nominal : le fichier copié est identique, à l'octet près, au
/// fichier coffre sur disque.
#[tokio::test]
async fn un_terminal_exporte_le_coffre_a_l_identique() {
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::at_root(dir.path().to_path_buf());
    ecrire_un_coffre(&paths);
    let source = std::fs::read(paths.vault()).unwrap();

    let handle = spawn_actor(dir.path());
    let mut terminal = connecter(handle.clone(), TrustClass::Terminal).await;

    let dossier_destination = tempfile::tempdir().unwrap();
    let destination = dossier_destination.path().join("copie.svault");
    assert_eq!(terminal.call(&exporter(&destination)).await, Response::Ok);
    assert_eq!(std::fs::read(&destination).unwrap(), source);
}

/// Copier des octets chiffrés n'exige aucune clé : l'export réussit sur un
/// coffre **verrouillé**, ce qui est précisément la propriété que justifie
/// `RequiredState::Any` (`crates/sidvault-proto/src/policy.rs`).
#[tokio::test]
async fn un_coffre_verrouille_s_exporte_quand_meme() {
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::at_root(dir.path().to_path_buf());
    ecrire_un_coffre(&paths);

    let handle = spawn_actor(dir.path());
    let mut terminal = connecter(handle.clone(), TrustClass::Terminal).await;
    // Jamais de `Unlock` envoyé : le coffre reste verrouillé tout du long.

    let dossier_destination = tempfile::tempdir().unwrap();
    let destination = dossier_destination.path().join("copie.svault");
    assert_eq!(terminal.call(&exporter(&destination)).await, Response::Ok);
    assert!(destination.exists());
}

/// Un `Renderer` peut exporter, un `Browser` non.
#[tokio::test]
async fn export_vault_est_refuse_a_browser_mais_ouvert_a_renderer() {
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::at_root(dir.path().to_path_buf());
    ecrire_un_coffre(&paths);
    let handle = spawn_actor(dir.path());

    let dossier_renderer = tempfile::tempdir().unwrap();
    let destination_renderer = dossier_renderer.path().join("copie.svault");
    let mut renderer = connecter(handle.clone(), TrustClass::Renderer).await;
    assert_eq!(
        renderer.call(&exporter(&destination_renderer)).await,
        Response::Ok
    );

    let dossier_browser = tempfile::tempdir().unwrap();
    let destination_browser = dossier_browser.path().join("copie.svault");
    let mut navigateur = connecter(handle.clone(), TrustClass::Browser).await;
    assert_eq!(
        navigateur.call(&exporter(&destination_browser)).await,
        Response::Error(ErrorKind::ClientNotAllowed)
    );
    assert!(!destination_browser.exists());
}

/// Sans fichier coffre, l'export échoue explicitement plutôt que de créer
/// un fichier vide ou de paniquer.
#[tokio::test]
async fn export_vault_sans_coffre_repond_novault() {
    let dir = tempfile::tempdir().unwrap();
    // Aucun `ecrire_un_coffre` : le fichier n'existe pas.
    let handle = spawn_actor(dir.path());
    let mut terminal = connecter(handle.clone(), TrustClass::Terminal).await;

    let destination = tempfile::tempdir().unwrap().path().join("copie.svault");
    assert_eq!(
        terminal.call(&exporter(&destination)).await,
        Response::Error(ErrorKind::NoVault)
    );
    assert!(!destination.exists());
}

/// Une destination à l'intérieur de la racine du coffre — ici le fichier
/// `vault.svault` lui-même — est refusée plutôt qu'écrasée : un export n'a
/// jamais de raison légitime de viser ce dossier, écrasement du coffre
/// courant ou d'une de ses sauvegardes.
#[tokio::test]
async fn exporter_vers_la_racine_du_coffre_est_refuse_sans_rien_ecraser() {
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::at_root(dir.path().to_path_buf());
    ecrire_un_coffre(&paths);
    let contenu_avant = std::fs::read(paths.vault()).unwrap();

    let handle = spawn_actor(dir.path());
    let mut terminal = connecter(handle.clone(), TrustClass::Terminal).await;

    assert_eq!(
        terminal.call(&exporter(&paths.vault())).await,
        Response::Error(ErrorKind::Internal)
    );
    assert_eq!(std::fs::read(paths.vault()).unwrap(), contenu_avant);
}

/// Le contenu n'est jamais interprété : un fichier coffre volontairement
/// corrompu s'exporte tout de même, ce qui prouve qu'aucun déchiffrement
/// n'est tenté en chemin.
#[tokio::test]
async fn un_coffre_corrompu_s_exporte_quand_meme_sans_tentative_de_dechiffrement() {
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::at_root(dir.path().to_path_buf());
    let octets_corrompus = vec![0xFFu8; 128];
    sidvault_agent::store::write_vault_atomically(&paths, &octets_corrompus, 1_700_000_000_000)
        .unwrap();

    let handle = spawn_actor(dir.path());
    let mut terminal = connecter(handle.clone(), TrustClass::Terminal).await;

    let dossier_destination = tempfile::tempdir().unwrap();
    let destination = dossier_destination.path().join("copie.svault");
    assert_eq!(terminal.call(&exporter(&destination)).await, Response::Ok);
    assert_eq!(std::fs::read(&destination).unwrap(), octets_corrompus);
}

/* ------------------------------------------------------------------ *
 * Relecture du coffre à chaque `Unlock`, `Status` vérifie le disque
 * (`docs/conception/specs/2026-08-24-agent-relit-le-coffre-design.md`)
 * ------------------------------------------------------------------ */

/// Modifie un coffre déjà écrit sur disque en lui ajoutant une entrée,
/// **sans passer par l'acteur** : ouvre le fichier, le déchiffre avec les
/// identifiants de test, ajoute l'entrée, réécrit — exactement ce que fait
/// `wallet_window::ajout` en mode direct depuis un processus séparé. C'est la
/// seule façon de simuler une écriture véritablement externe dans ce
/// harnais de test ; un second client connecté au même acteur (via
/// `connecter`) ne le fait pas, puisque l'acteur rafraîchit déjà son propre
/// `vault_bytes`/`unlocked` sur toute écriture qu'il médiatise lui-même,
/// quel que soit le client qui l'a demandée. Rend l'identifiant hexadécimal
/// de l'entrée ajoutée, dans la même forme que `EntrySummary::id`.
fn ecrire_une_entree_hors_de_l_acteur(paths: &VaultPaths, titre: &str) -> String {
    let bytes = std::fs::read(paths.vault()).unwrap();
    let credentials = sidvault_core::Credentials::PasswordKeyfile {
        password: MDP,
        keyfile: KEYFILE,
    };
    let mut coffre = sidvault_core::LockedVault::parse(&bytes)
        .unwrap()
        .unlock(&credentials)
        .unwrap();

    let mut rng = TestRng::new(99);
    let id = sidvault_core::model::EntryId::generate(&mut rng);
    let meta = sidvault_core::model::EntryMeta {
        id,
        kind: sidvault_core::model::EntryKind::Login,
        title: titre.to_owned(),
        urls: vec![],
        username: None,
        folder: None,
        tags: vec![],
        created_at: 0,
        updated_at: 0,
    };
    let secret = sidvault_core::model::EntrySecret {
        password: Some("s3cr3t".to_owned()),
        note: None,
        totp: None,
    };
    coffre
        .upsert(meta, &secret, 1_700_000_001_000, &mut rng)
        .unwrap();

    let nouveaux_bytes = coffre.serialize(&mut rng).unwrap();
    sidvault_agent::store::write_vault_atomically(paths, &nouveaux_bytes, 1_700_000_001_000)
        .unwrap();

    sidvault_agent::convert::entry_id_to_hex(&id)
}

/// **Le test qui prouve le symptôme constaté en usage réel** : une écriture
/// externe du fichier coffre, survenue avant tout déverrouillage sur cet
/// acteur, doit devenir visible au premier déverrouillage, sans redémarrer
/// l'agent.
#[tokio::test]
async fn un_deverrouillage_relit_le_coffre_modifie_depuis_le_demarrage_de_l_agent() {
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::at_root(dir.path().to_path_buf());
    ecrire_un_coffre(&paths);

    let handle = spawn_actor(dir.path());

    // Écriture véritablement externe : rien de ceci ne passe par l'acteur.
    let ajoutee = ecrire_une_entree_hors_de_l_acteur(&paths, "Ajoutée après coup");

    let mut terminal = connecter(handle.clone(), TrustClass::Terminal).await;
    // Le coffre n'a jamais été déverrouillé sur cet acteur avant cet appel,
    // donc pas besoin de Lock d'abord.
    assert_eq!(
        terminal
            .call(&Request::Unlock(UnlockArgs {
                master_password: SecretText::new(String::from_utf8(MDP.to_vec()).unwrap()),
                keyfile: SecretBlob::new(KEYFILE.to_vec()),
            }))
            .await,
        Response::Unlocked
    );

    let entrees = match terminal.call(&lister("")).await {
        Response::Entries(e) => e,
        autre => panic!("réponse inattendue : {autre:?}"),
    };
    assert!(
        entrees.iter().any(|e| e.id == ajoutee),
        "l'entrée écrite hors de l'acteur avant tout déverrouillage devrait apparaître"
    );
}

/// `Status` doit dire vrai sur l'existence du fichier même quand aucun
/// déverrouillage n'a eu lieu depuis que le coffre a été créé après le
/// démarrage de l'agent.
#[tokio::test]
async fn status_reflete_un_coffre_cree_apres_le_demarrage_de_l_agent() {
    let dir = tempfile::tempdir().unwrap();
    let handle = spawn_actor(dir.path());

    let mut client = connecter(handle.clone(), TrustClass::Terminal).await;
    match client.call(&Request::Status).await {
        Response::Status(info) => assert!(!info.vault_present, "aucun coffre ne devrait exister"),
        autre => panic!("réponse inattendue : {autre:?}"),
    }

    let paths = VaultPaths::at_root(dir.path().to_path_buf());
    ecrire_un_coffre(&paths);

    match client.call(&Request::Status).await {
        Response::Status(info) => assert!(
            info.vault_present,
            "le coffre créé après le démarrage de l'agent devrait être signalé présent"
        ),
        autre => panic!("réponse inattendue : {autre:?}"),
    }
}

/// Propriété inverse de celle du Step 1 : une session **déjà déverrouillée**
/// ne doit pas se mettre à jour toute seule quand le fichier change sous
/// elle — seul un nouveau déverrouillage relit le disque.
#[tokio::test]
async fn un_coffre_deja_deverrouille_ne_se_met_pas_a_jour_tout_seul() {
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::at_root(dir.path().to_path_buf());
    ecrire_un_coffre(&paths);
    let handle = spawn_actor(dir.path());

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

    // Écriture externe pendant que cette session reste ouverte.
    ecrire_une_entree_hors_de_l_acteur(&paths, "Écrite pendant la session");

    let entrees = match terminal.call(&lister("")).await {
        Response::Entries(e) => e,
        autre => panic!("réponse inattendue : {autre:?}"),
    };
    assert!(
        !entrees.iter().any(|e| e.title == "Écrite pendant la session"),
        "une session déjà déverrouillée ne doit pas voir une écriture externe sans se reverrouiller"
    );
}
