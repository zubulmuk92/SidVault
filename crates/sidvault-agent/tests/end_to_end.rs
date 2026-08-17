//! Scénario de bout en bout complet, à travers de vrais processus et un
//! vrai pipe nommé (`docs/j2a-spec.md` §9.2).
//!
//! Agent réel démarré verrouillé, `sidvault-testclient` réel se connectant
//! au pipe, déverrouillage par mot de passe et fichier-clé, création puis
//! révélation nominative d'un secret, verrouillage manuel, coupure d'accès
//! après verrouillage, puis rejet d'un binaire imposteur par le même
//! serveur réel.

mod support;

use support::{hex, AgentProcess, TestClientProcess};

// Le script du client de test sépare ses arguments sur les espaces (voir
// `crates/sidvault-testclient/src/main.rs`) : le mot de passe de ce
// scénario ne peut donc pas en contenir.
const MDP: &str = "mot-de-passe-de-bout-en-bout-assez-long-pour-etre-credible";
const KEYFILE: &[u8] = &[0x77; 32];

#[test]
fn scenario_complet_avec_agent_et_pipe_reels() {
    let tag = support::unique_instance_tag();
    let agent = AgentProcess::start_with_vault(&tag, MDP.as_bytes(), KEYFILE);

    let mut client = TestClientProcess::connect(&agent.pipe_path);

    let statut = client.send("status");
    assert!(
        statut.starts_with("STATUS state=verrouillé"),
        "statut inattendu : {statut}"
    );

    let deverrouille = client.send(&format!("unlock {MDP} {}", hex(KEYFILE)));
    assert_eq!(deverrouille, "UNLOCKED", "le déverrouillage a échoué");

    let liste_vide = client.send("list");
    assert!(
        liste_vide.starts_with("ENTRIES n=0"),
        "liste inattendue : {liste_vide}"
    );

    let sauvegarde = client.send("create MonSite mot-de-passe-a-reveler");
    assert!(
        sauvegarde.starts_with("SAVED id="),
        "réponse de création inattendue : {sauvegarde}"
    );
    let id = sauvegarde.strip_prefix("SAVED id=").unwrap().to_owned();

    let liste = client.send("list");
    assert!(
        liste.starts_with("ENTRIES n=1"),
        "liste inattendue après création : {liste}"
    );

    let revele = client.send(&format!("reveal {id} password"));
    assert_eq!(
        revele, "SECRET mot-de-passe-a-reveler",
        "révélation inattendue : {revele}"
    );

    let verrouille = client.send("lock");
    assert_eq!(verrouille, "OK");

    // La diffusion de l'événement (une tâche tokio séparée côté agent) et
    // la réponse corrélée à `Lock` (calculée puis écrite dans la foulée) ne
    // sont pas garanties d'atteindre le fil dans le même ordre : la tâche
    // d'événement doit encore être planifiée. Une commande de plus laisse
    // le temps à cette diffusion de rejoindre le tampon de sortie, sans
    // rien affirmer sur un ordre que le protocole ne promet pas.
    let _ = client.send("status");

    // Le verrouillage a dû produire un événement `StateChanged`, observé
    // par ce même client qui vient de l'émettre, comme tout autre abonné.
    assert!(
        client.evenements_observes.iter().any(|e| e == "verrouillé"),
        "aucun événement de verrouillage observé : {:?}",
        client.evenements_observes
    );

    // Une révélation après verrouillage doit être refusée, jamais
    // silencieusement servie depuis un reste en mémoire.
    let refuse = client.send(&format!("reveal {id} password"));
    assert!(
        refuse.starts_with("ERROR"),
        "la révélation après verrouillage aurait dû être refusée : {refuse}"
    );
    assert!(
        refuse.contains("VaultLocked"),
        "erreur inattendue après verrouillage : {refuse}"
    );

    client.quit();
}

#[test]
fn un_binaire_imposteur_copie_hors_de_la_racine_est_rejete_par_le_meme_serveur() {
    let tag = support::unique_instance_tag();
    let agent = AgentProcess::start_with_vault(&tag, MDP.as_bytes(), KEYFILE);

    // Une copie du client de test, byte pour byte, mais placée hors de la
    // racine de confiance retenue par l'agent (le répertoire de son propre
    // exécutable) : rejetée avant même d'atteindre `Hello`
    // (`docs/j2a-spec.md` §4.2, §9.2).
    let ailleurs = tempfile::tempdir().unwrap();
    let copie = ailleurs.path().join("sidvault-testclient.exe");
    std::fs::copy(support::binary_path("sidvault-testclient"), &copie).unwrap();

    let mut enfant = std::process::Command::new(&copie)
        .arg(&agent.pipe_path)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("la copie doit pouvoir démarrer en tant que processus");

    // Fermer immédiatement l'entrée standard : l'imposteur n'a de toute
    // façon rien à envoyer, la connexion doit être coupée par l'agent avant
    // qu'aucune commande n'ait de sens à lui donner.
    drop(enfant.stdin.take());

    let statut = enfant.wait().expect("attente du processus imposteur");
    assert!(
        !statut.success(),
        "un imposteur hors de la racine de confiance n'aurait pas dû compléter sa poignée de main"
    );

    // Le vrai client, depuis la vraie racine, doit toujours pouvoir se
    // connecter : le rejet de l'imposteur n'a pas laissé le serveur dans un
    // état où il refuserait un client légitime.
    let mut client = TestClientProcess::connect(&agent.pipe_path);
    assert_eq!(
        client.send("status").split_whitespace().next(),
        Some("STATUS")
    );
    client.quit();
}
