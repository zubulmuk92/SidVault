//! Le relais, exercé comme un navigateur l'exercerait : un vrai processus,
//! lancé avec l'origine d'une extension en argument, nourri de trames de
//! native messaging sur son entrée standard.
//!
//! **Ces tests exécutent de vrais binaires du workspace et ne les compilent
//! pas.** La CI fait `cargo build --workspace --all-features` avant
//! `cargo test`, pour la raison expliquée dans
//! `crates/sidvault-agent/tests/support/mod.rs` : un `cargo build` lancé depuis
//! un test attend le verrou de `target` que le cargo extérieur détient déjà.
//!
//! Le parcours complet contre un agent réel vit ici plutôt que dans les tests
//! de `sidvault-agent`, parce que c'est le relais qu'il vérifie : il déverrouille
//! le coffre par `sidvault-testclient`, puis ne parle plus que le JSON du pont.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

/// Origine d'extension autorisée par le manifeste que ces tests écrivent.
/// Trente-deux lettres, comme un identifiant réel attribué par Chrome.
const ORIGINE_AUTORISEE: &str = "chrome-extension://abcdefghijklmnopabcdefghijklmnop/";

/// Origine jamais autorisée.
const ORIGINE_ETRANGERE: &str = "chrome-extension://zyxwvutsrqponmlkzyxwvutsrqponmlk/";

const MOT_DE_PASSE_MAITRE: &str = "Mdp-Test-2026";
const MOT_DE_PASSE_ENTREE: &str = "s3cr3t-de-test";

/// Graine du générateur TOTP de l'entrée à second facteur. **Inventée pour ces
/// tests**, et jamais lue par le relais ni par l'extension : elle n'existe que
/// pour qu'un code puisse réellement être calculé par l'agent, seul endroit du
/// système où une graine entre.
const GRAINE_ENTREE: &str = "GEZDGNBVGY3TQOJQ";

/// Délai au-delà duquel on considère que le relais ne répondra pas. Généreux :
/// un déverrouillage Argon2id occupe l'agent une seconde et demie.
const DELAI: Duration = Duration::from_secs(30);

/// Répertoire de sortie de cargo contenant les binaires du workspace.
fn repertoire_cible() -> PathBuf {
    let exe = std::env::current_exe().expect("chemin de l'exécutable de test");
    exe.parent()
        .and_then(|p| p.parent())
        .expect("structure de répertoire de cargo inattendue")
        .to_path_buf()
}

fn binaire(nom: &str) -> PathBuf {
    let chemin = repertoire_cible().join(format!("{nom}.exe"));
    assert!(
        chemin.exists(),
        "{} est absent : ce test exécute de vrais binaires du workspace et ne les compile pas \
         lui-même. Lancez d'abord :\n    cargo build --workspace --all-features",
        chemin.display()
    );
    chemin
}

/// Écrit le manifeste d'hôte natif à côté des binaires.
///
/// C'est **le seul endroit** où le relais accepte de lire sa liste
/// d'autorisation : à côté de son propre exécutable. Ces tests écrivent donc
/// dans le répertoire de sortie de cargo, avec toujours le même contenu, pour
/// que des tests concurrents ne se contredisent pas.
fn ecrire_manifeste_hote() {
    let chemin = repertoire_cible().join("ch.sidvault.proxy.json");
    let contenu = format!(
        r#"{{"name":"ch.sidvault.proxy","description":"Relais SidVault (tests)",
             "path":"{}","type":"stdio","allowed_origins":["{}"]}}"#,
        binaire("sidvault-proxy")
            .display()
            .to_string()
            .replace('\\', "\\\\"),
        ORIGINE_AUTORISEE
    );
    std::fs::write(&chemin, contenu).expect("écriture du manifeste d'hôte");
}

/// Étiquette d'instance unique, pour n'entrer en collision avec aucun agent.
fn etiquette_unique() -> String {
    use std::sync::atomic::{AtomicU32, Ordering};
    static COMPTEUR: AtomicU32 = AtomicU32::new(0);
    format!(
        "px{}-{}",
        std::process::id(),
        COMPTEUR.fetch_add(1, Ordering::Relaxed)
    )
}

fn hex(octets: &[u8]) -> String {
    let mut texte = String::with_capacity(octets.len() * 2);
    for octet in octets {
        texte.push_str(&format!("{octet:02x}"));
    }
    texte
}

/// Relais lancé comme le navigateur le lance : origine en argument, trames de
/// native messaging sur l'entrée et la sortie standard.
struct Relais {
    enfant: Child,
    /// `Option` pour que [`Relais::fermer`] puisse la refermer sans démonter
    /// une valeur qui implémente `Drop`.
    entree: Option<std::process::ChildStdin>,
    trames: Receiver<Vec<u8>>,
}

impl Relais {
    fn lancer(arguments: &[&str]) -> Self {
        ecrire_manifeste_hote();
        let mut enfant = Command::new(binaire("sidvault-proxy"))
            .args(arguments)
            // Ce processus est l'enfant du harnais de test, pas de Chrome ou
            // Edge : sans cette variable, `crate::parent` le refuserait comme
            // n'importe quel appelant qui ne peut pas se réclamer d'un
            // navigateur. N'a d'effet que si le binaire a été compilé avec la
            // fonctionnalité `test-support` (`required-features` de ce
            // `[[test]]`, `Cargo.toml`) : absente d'un binaire livré.
            .env("SIDVAULT_PROXY_TEST_SKIP_PARENT_CHECK", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            // La sortie d'erreur du relais est son journal : héritée, elle
            // apparaît dans la sortie du test, ce qui est exactement ce qu'on
            // veut voir quand un cas échoue.
            .stderr(Stdio::inherit())
            .spawn()
            .expect("le relais doit démarrer");

        let entree = enfant.stdin.take().expect("entrée standard du relais");
        let mut sortie = enfant.stdout.take().expect("sortie standard du relais");
        let (envoi, trames) = mpsc::channel();
        // Un fil de lecture plutôt qu'une lecture bloquante dans le test : une
        // lecture bloquante sur un relais muet ferait un test qui ne se termine
        // pas, et un test qui ne se termine pas ne dit rien.
        std::thread::spawn(move || loop {
            let mut prefixe = [0u8; 4];
            if sortie.read_exact(&mut prefixe).is_err() {
                return;
            }
            let mut corps = vec![0u8; u32::from_le_bytes(prefixe) as usize];
            if sortie.read_exact(&mut corps).is_err() {
                return;
            }
            if envoi.send(corps).is_err() {
                return;
            }
        });

        Self {
            enfant,
            entree: Some(entree),
            trames,
        }
    }

    /// Envoie une trame, exactement comme le navigateur : longueur puis JSON.
    fn envoyer(&mut self, json: &str) {
        let mut trame = (json.len() as u32).to_le_bytes().to_vec();
        trame.extend_from_slice(json.as_bytes());
        let entree = self.entree.as_mut().expect("entrée encore ouverte");
        entree.write_all(&trame).expect("écriture vers le relais");
        entree.flush().expect("vidage vers le relais");
    }

    /// Envoie des octets bruts — pour les cas qui ne sont pas des messages.
    fn envoyer_brut(&mut self, octets: &[u8]) {
        let entree = self.entree.as_mut().expect("entrée encore ouverte");
        let _ = entree.write_all(octets);
        let _ = entree.flush();
    }

    /// Lit la prochaine trame et l'analyse, ou échoue au bout du délai.
    fn lire(&mut self) -> serde_json::Value {
        match self.trames.recv_timeout(DELAI) {
            Ok(corps) => {
                let texte = String::from_utf8(corps).expect("le relais écrit de l'UTF-8");
                println!("← {texte}");
                serde_json::from_str(&texte).expect("le relais écrit du JSON")
            }
            Err(RecvTimeoutError::Timeout) => panic!("le relais n'a rien répondu en {DELAI:?}"),
            Err(RecvTimeoutError::Disconnected) => {
                panic!("le relais a fermé sa sortie sans répondre")
            }
        }
    }

    /// Lit la prochaine trame corrélée à `id`, en laissant passer les
    /// événements poussés par l'agent, qui n'en portent pas.
    fn lire_reponse(&mut self, id: u64) -> serde_json::Value {
        loop {
            let trame = self.lire();
            if trame.get("id").is_none() {
                continue;
            }
            assert_eq!(trame["id"], id, "réponse corrélée à une autre requête");
            return trame;
        }
    }

    /// Lit `combien` réponses corrélées, dans l'ordre où elles arrivent, en
    /// laissant passer les événements.
    fn reponses(&mut self, combien: usize) -> Vec<serde_json::Value> {
        (0..combien)
            .map(|_| loop {
                let trame = self.lire();
                if trame.get("id").is_some() {
                    return trame;
                }
            })
            .collect()
    }

    /// Vérifie qu'aucune trame ne sort, ce qui est le comportement attendu
    /// après une violation de cadrage.
    fn aucune_trame(&mut self) {
        match self.trames.recv_timeout(Duration::from_secs(2)) {
            Ok(corps) => panic!("trame inattendue : {}", String::from_utf8_lossy(&corps)),
            Err(RecvTimeoutError::Timeout) | Err(RecvTimeoutError::Disconnected) => {}
        }
    }

    /// Ferme l'entrée standard, comme le fait un navigateur qui se ferme, et
    /// rend le code de sortie du relais.
    fn fermer(mut self) -> Option<i32> {
        drop(self.entree.take());
        let etat = self.enfant.wait().expect("attente du relais");
        etat.code()
    }
}

impl Drop for Relais {
    fn drop(&mut self) {
        let _ = self.enfant.kill();
        let _ = self.enfant.wait();
    }
}

/// Place ce processus de test dans un job Windows qui tue toute sa
/// descendance quand il se termine, une seule fois par binaire de test.
///
/// L'agent se relance sous un jeton restreint puis le processus d'origine se
/// termine : `AgentReel::enfant` est mort aussitôt, et le tuer au `Drop`
/// laissait le vrai agent orphelin. Un enfant créé dans le job y entre
/// d'office, sans course ; le handle n'est jamais fermé à la main, sa
/// fermeture par Windows à la sortie de ce processus (même sur panique) est
/// ce qui tue les agents. Même mécanisme que
/// `crates/sidvault-agent/tests/support/mod.rs`.
fn rattacher_a_un_job_tueur() {
    use std::sync::Once;
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    static UNE_FOIS: Once = Once::new();
    UNE_FOIS.call_once(|| {
        // SAFETY: appels Win32 sans pointeur entrant hormis `info`, une
        // structure locale initialisée et vivante pendant l'appel, dont la
        // taille passée est exactement la sienne.
        unsafe {
            let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            assert!(!job.is_null(), "CreateJobObjectW a échoué");
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok = SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                std::ptr::from_ref(&info).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            assert!(ok != 0, "SetInformationJobObject a échoué");
            let ok = AssignProcessToJobObject(job, GetCurrentProcess());
            assert!(ok != 0, "AssignProcessToJobObject a échoué");
        }
    });
}

/// Agent réel, avec son `%LOCALAPPDATA%` isolé et son coffre.
struct AgentReel {
    enfant: Child,
    _localappdata: tempfile::TempDir,
    etiquette: String,
    pipe: String,
    keyfile_hex: String,
    /// Identifiant de l'entrée « GitHub » créée avant le démarrage. **Sans
    /// générateur TOTP** : c'est celle qui sert au remplissage.
    entree: String,
    /// Identifiant d'une seconde entrée, sur la même origine, **portant un
    /// générateur TOTP**.
    ///
    /// Elle existe pour que le chemin du code à usage unique soit exerçable de
    /// bout en bout à travers le relais, ce que l'entrée précédente ne permet
    /// pas : sans graine, toute demande de code s'arrête sur `EntryNotFound`
    /// avant d'avoir rien prouvé sur les règles d'origine. Une entrée à graine
    /// n'est pas créable depuis le navigateur — la classe `Browser` n'envoie
    /// jamais de graine — donc elle est écrite ici, par le CLI, comme le coffre
    /// lui-même.
    entree_totp: String,
}

impl AgentReel {
    /// Crée un coffre, y met une entrée, et démarre l'agent — **verrouillé**.
    ///
    /// L'agent ne relit jamais le disque après son démarrage : le coffre doit
    /// donc exister avant lui.
    fn demarrer() -> Self {
        let localappdata = tempfile::tempdir().expect("répertoire temporaire");
        let dossier = localappdata.path().join("SidVault");
        std::fs::create_dir_all(&dossier).expect("création du dossier du coffre");
        let coffre = dossier.join("vault.svault");

        devtest(&coffre, &["init", "--confirmer"]);
        let ajout = devtest(
            &coffre,
            &[
                "add",
                "--title",
                "GitHub",
                "--username",
                "moi",
                "--password",
                MOT_DE_PASSE_ENTREE,
                "--url",
                "https://github.com",
            ],
        );
        // « Entrée ajoutée : <identifiant> »
        let entree = identifiant_ajoute(&ajout);

        // Seconde entrée, même origine, avec un générateur TOTP : c'est elle qui
        // permet d'exercer `TotpCode` pour de vrai à travers le relais.
        let ajout_totp = devtest(
            &coffre,
            &[
                "add",
                "--title",
                "GitHub — second facteur",
                "--username",
                "moi",
                "--password",
                MOT_DE_PASSE_ENTREE,
                "--url",
                "https://github.com",
                "--totp-secret",
                GRAINE_ENTREE,
            ],
        );
        let entree_totp = identifiant_ajoute(&ajout_totp);

        let keyfile = std::fs::read(dossier.join("vault.keyfile")).expect("lecture du fichier-clé");
        let etiquette = etiquette_unique();
        rattacher_a_un_job_tueur();
        let enfant = Command::new(binaire("sidvault-agent"))
            .args(["--instance-tag", &etiquette])
            .env("LOCALAPPDATA", localappdata.path())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("l'agent doit démarrer");

        // Le SID est résolu par la fonction du relais lui-même : ce test est
        // ainsi sensible à une divergence de forme de nom de pipe.
        let sid = sidvault_proxy::sid::current_user_sid_string().expect("SID courant");
        let pipe = sidvault_proxy::sid::pipe_name(&sid, &etiquette);
        attendre_le_pipe(&pipe);

        Self {
            enfant,
            _localappdata: localappdata,
            etiquette,
            pipe,
            keyfile_hex: hex(&keyfile),
            entree,
            entree_totp,
        }
    }

    /// Déverrouille par `sidvault-testclient`, seul client de classe `Terminal`
    /// du dépôt : le relais, lui, n'a pas le droit d'envoyer `Unlock` et ne doit
    /// jamais voir un mot de passe maître.
    fn deverrouiller(&self) {
        let sortie = self.parler(&format!(
            "unlock {MOT_DE_PASSE_MAITRE} {}",
            self.keyfile_hex
        ));
        assert!(
            sortie.contains("UNLOCKED"),
            "le déverrouillage a échoué : {sortie}"
        );
    }

    /// Envoie une commande au client de test et rend sa sortie.
    fn parler(&self, commande: &str) -> String {
        let mut client = Command::new(binaire("sidvault-testclient"))
            .arg(&self.pipe)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("le client de test doit démarrer");
        {
            let entree = client.stdin.as_mut().expect("entrée du client de test");
            writeln!(entree, "{commande}").expect("écriture vers le client de test");
            writeln!(entree, "quit").expect("écriture vers le client de test");
        }
        let sortie = client
            .wait_with_output()
            .expect("attente du client de test");
        String::from_utf8_lossy(&sortie.stdout).into_owned()
    }
}

impl Drop for AgentReel {
    fn drop(&mut self) {
        let _ = self.enfant.kill();
        let _ = self.enfant.wait();
    }
}

/// Attend que le pipe accepte une connexion, par sondage.
///
/// La connexion de sonde est refusée par la vérification de binaire — le
/// processus de test ne figure pas au manifeste de l'agent — ce qui est sans
/// conséquence : l'agent crée une instance neuve après chaque connexion,
/// acceptée ou non.
fn attendre_le_pipe(nom: &str) {
    let debut = Instant::now();
    loop {
        if std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(nom)
            .is_ok()
        {
            return;
        }
        assert!(
            debut.elapsed() < Duration::from_secs(20),
            "le pipe {nom} n'est jamais devenu disponible"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Extrait l'identifiant d'un « Entrée ajoutée : <identifiant> ».
fn identifiant_ajoute(ligne: &str) -> String {
    let identifiant = ligne
        .rsplit(' ')
        .next()
        .expect("identifiant de l'entrée ajoutée")
        .trim()
        .to_owned();
    assert_eq!(
        identifiant.len(),
        32,
        "identifiant inattendu : {identifiant}"
    );
    identifiant
}

/// Lance `sidvault-devtest` sur un coffre donné, et rend sa dernière ligne.
fn devtest(coffre: &Path, arguments: &[&str]) -> String {
    let sortie = Command::new(binaire("sidvault-devtest"))
        .args([
            "--coffre",
            &coffre.display().to_string(),
            "--mot-de-passe",
            MOT_DE_PASSE_MAITRE,
        ])
        .args(arguments)
        .output()
        .expect("sidvault-devtest doit s'exécuter");
    assert!(
        sortie.status.success(),
        "sidvault-devtest {arguments:?} a échoué : {}{}",
        String::from_utf8_lossy(&sortie.stdout),
        String::from_utf8_lossy(&sortie.stderr)
    );
    String::from_utf8_lossy(&sortie.stdout)
        .lines()
        .last()
        .unwrap_or_default()
        .to_owned()
}

/* ------------------------------------------------------------------ *
 * Refus : l'appelant
 * ------------------------------------------------------------------ */

#[test]
fn une_origine_hors_liste_est_refusee_sans_qu_aucun_agent_soit_joint() {
    let mut relais = Relais::lancer(&[ORIGINE_ETRANGERE, "--parent-window=1234"]);
    relais.envoyer(r#"{"pont":1,"id":1,"kind":"Status","args":{}}"#);
    let reponse = relais.lire_reponse(1);
    assert_eq!(reponse["ok"], false);
    assert_eq!(reponse["error"], "appelant-refuse");
    assert_eq!(relais.fermer(), Some(0));
}

#[test]
fn une_origine_absente_est_refusee() {
    // Ce que voit le relais quand ce n'est pas un navigateur qui l'a lancé.
    let mut relais = Relais::lancer(&[]);
    relais.envoyer(r#"{"pont":1,"id":7,"kind":"FillCredential","args":{"origin":"https://github.com","id":"00","top_origin":"https://github.com"}}"#);
    let reponse = relais.lire_reponse(7);
    assert_eq!(reponse["error"], "appelant-refuse");
}

/* ------------------------------------------------------------------ *
 * Refus : la trame
 * ------------------------------------------------------------------ */

#[test]
fn une_longueur_annoncee_absurde_est_refusee_sans_reponse_et_sans_allocation() {
    let mut relais = Relais::lancer(&[ORIGINE_AUTORISEE]);
    // Quatre octets annonçant 4 Gio, et rien derrière. Un relais qui croirait
    // ce préfixe réserverait quatre gigaoctets avant de constater que rien ne
    // suit ; celui-ci refuse et s'arrête.
    relais.envoyer_brut(&u32::MAX.to_le_bytes());
    relais.aucune_trame();
    assert_eq!(relais.fermer(), Some(1), "le refus doit être un échec");
}

#[test]
fn un_message_hors_de_la_liste_relayable_est_refuse() {
    let mut relais = Relais::lancer(&[ORIGINE_AUTORISEE]);
    relais.envoyer(r#"{"pont":1,"id":1,"kind":"RevealSecret","args":{"id":"01","field":"Password","reason":"Autofill"}}"#);
    assert_eq!(relais.lire_reponse(1)["error"], "message-inconnu");
    relais.envoyer(r#"{"pont":1,"id":2,"kind":"OpenDesktopWindow","args":{}}"#);
    assert_eq!(relais.lire_reponse(2)["error"], "message-inconnu");
}

/* ------------------------------------------------------------------ *
 * Refus : l'agent
 * ------------------------------------------------------------------ */

#[test]
fn sans_agent_la_reponse_nomme_l_agent_et_non_le_relais() {
    // Une étiquette d'instance que personne n'écoute : le relais est bien
    // installé et répond, mais l'agent n'est pas là.
    let mut relais = Relais::lancer(&[
        ORIGINE_AUTORISEE,
        "--instance-tag",
        "aucun-agent-ne-porte-cette-etiquette",
    ]);
    relais.envoyer(r#"{"pont":1,"id":3,"kind":"Status","args":{}}"#);
    let reponse = relais.lire_reponse(3);
    assert_eq!(reponse["ok"], false);
    assert_eq!(reponse["error"], "agent-absent");
    // Et le relais reste utilisable : l'agent peut démarrer entre deux
    // requêtes, et une seconde tentative ne doit pas se heurter à un relais
    // définitivement fâché.
    relais.envoyer(r#"{"pont":1,"id":4,"kind":"Status","args":{}}"#);
    assert_eq!(relais.lire_reponse(4)["error"], "agent-absent");
}

/* ------------------------------------------------------------------ *
 * Le parcours complet, contre un agent réel
 * ------------------------------------------------------------------ */

/// # Pourquoi ces requêtes partent en rafale, et pourquoi il y a des tentatives
///
/// L'agent verrouille le coffre après dix minutes **sans entrée clavier ou
/// souris sur la session Windows** — `GetLastInputInfo`, donc l'inactivité de
/// l'utilisateur et non celle de ses clients (`docs/design.md` §7.3). Sur une
/// machine qui exécute des tests sans personne devant, ce seuil est franchi en
/// permanence : le contrôle périodique reverrouille alors le coffre dans les
/// vingt secondes qui suivent chaque déverrouillage, quoi que fasse un client.
///
/// Les requêtes sont donc envoyées **toutes d'un coup** juste après le
/// déverrouillage — l'agent les sert dans l'ordre, sans creux où le
/// verrouillage puisse se glisser — et la rafale est rejouée si un
/// verrouillage l'a quand même coupée. Sans cela, ce test échouerait au hasard,
/// sur un comportement correct de l'agent.
#[test]
fn un_parcours_complet_contre_un_agent_reel() {
    let agent = AgentReel::demarrer();

    for tentative in 1..=5 {
        let mut relais = Relais::lancer(&[
            ORIGINE_AUTORISEE,
            "--parent-window=1234",
            "--instance-tag",
            &agent.etiquette,
        ]);
        agent.deverrouiller();

        // 1. L'état du coffre. 2. Les métadonnées. 3. Le remplissage sur
        // l'origine exacte. 4. Le même dans un cadre d'origine tierce.
        // 5. Sans origine de premier niveau. 6. Sur une autre origine.
        // 7. Un code TOTP sur une entrée qui n'en porte pas.
        //
        // Puis le code à usage unique, sur l'entrée qui porte un générateur, avec
        // les mêmes quatre variantes que le remplissage (`docs/design.md` §6.2
        // point 6) : 8. origine exacte — le seul cas servi. 9. cadre d'origine
        // tierce dont l'origine correspond pourtant à l'entrée. 10. sans origine
        // de premier niveau. 11. **sans aucune origine**, ce qui était le seul
        // comportement possible avant ce jalon et rendait alors un code valide.
        relais.envoyer(r#"{"pont":1,"id":1,"kind":"Status","args":{}}"#);
        relais.envoyer(
            r#"{"pont":1,"id":2,"kind":"ListEntries","args":{"folder":null,"tag":null,"search":null}}"#,
        );
        relais.envoyer(&format!(
            r#"{{"pont":1,"id":3,"kind":"FillCredential","args":{{"origin":"https://github.com","id":"{ENTREE}","top_origin":"https://github.com"}}}}"#,
            ENTREE = agent.entree
        ));
        relais.envoyer(&format!(
            r#"{{"pont":1,"id":4,"kind":"FillCredential","args":{{"origin":"https://github.com","id":"{ENTREE}","top_origin":"https://malveillant.invalid"}}}}"#,
            ENTREE = agent.entree
        ));
        relais.envoyer(&format!(
            r#"{{"pont":1,"id":5,"kind":"FillCredential","args":{{"origin":"https://github.com","id":"{ENTREE}"}}}}"#,
            ENTREE = agent.entree
        ));
        relais.envoyer(&format!(
            r#"{{"pont":1,"id":6,"kind":"FillCredential","args":{{"origin":"https://evil.net","id":"{ENTREE}","top_origin":"https://evil.net"}}}}"#,
            ENTREE = agent.entree
        ));
        relais.envoyer(&format!(
            r#"{{"pont":1,"id":7,"kind":"TotpCode","args":{{"id":"{ENTREE}","origin":"https://github.com","top_origin":"https://github.com"}}}}"#,
            ENTREE = agent.entree
        ));
        relais.envoyer(&format!(
            r#"{{"pont":1,"id":8,"kind":"TotpCode","args":{{"id":"{ENTREE}","origin":"https://github.com","top_origin":"https://github.com"}}}}"#,
            ENTREE = agent.entree_totp
        ));
        relais.envoyer(&format!(
            r#"{{"pont":1,"id":9,"kind":"TotpCode","args":{{"id":"{ENTREE}","origin":"https://github.com","top_origin":"https://malveillant.invalid"}}}}"#,
            ENTREE = agent.entree_totp
        ));
        relais.envoyer(&format!(
            r#"{{"pont":1,"id":10,"kind":"TotpCode","args":{{"id":"{ENTREE}","origin":"https://github.com"}}}}"#,
            ENTREE = agent.entree_totp
        ));
        relais.envoyer(&format!(
            r#"{{"pont":1,"id":11,"kind":"TotpCode","args":{{"id":"{ENTREE}"}}}}"#,
            ENTREE = agent.entree_totp
        ));

        let recues = relais.reponses(11);
        let verrouille = recues.iter().any(|trame| trame["error"] == "VaultLocked");
        if verrouille {
            assert!(
                tentative < 5,
                "le contrôle d'inactivité a coupé les cinq tentatives"
            );
            continue;
        }

        let statut = &recues[0];
        assert_eq!(statut["kind"], "Status");
        assert_eq!(statut["state"], "Unlocked");
        assert_eq!(statut["vault_present"], true);
        // Le mode du manifeste remonte tel quel : l'extension l'affiche pour ne
        // pas laisser croire à une protection qu'elle n'a pas.
        assert_eq!(statut["manifest_mode"], "Development");

        let entrees = &recues[1];
        assert_eq!(entrees["kind"], "Entries");
        let liste = entrees["entries"].as_array().expect("un tableau d'entrées");
        let github = liste
            .iter()
            .find(|e| e["id"] == agent.entree.as_str())
            .expect("l'entrée créée doit être listée");
        assert_eq!(github["title"], "GitHub");
        assert_eq!(github["username"], "moi");
        assert_eq!(github["urls"][0], "https://github.com");
        assert!(
            !entrees.to_string().contains(MOT_DE_PASSE_ENTREE),
            "aucun mot de passe ne doit apparaître dans des métadonnées"
        );

        // Le remplissage servi : c'est le seul secret que la classe `Browser`
        // puisse obtenir, et il arrive dans `value`, avec son nom d'utilisateur.
        let secret = &recues[2];
        assert_eq!(secret["ok"], true);
        assert_eq!(secret["kind"], "Secret");
        assert_eq!(secret["field"], "Password");
        assert_eq!(secret["value"], MOT_DE_PASSE_ENTREE);
        assert_eq!(secret["username"], "moi");

        // Les trois refus. Le premier est celui qui compte : la règle du cadre
        // d'origine tierce est **atteignable à travers le relais**, et c'est
        // l'agent qui la prononce. Les trois sont indistinguables entre eux, à
        // dessein.
        for (rang, refus) in recues.iter().enumerate().take(6).skip(3) {
            assert_eq!(refus["ok"], false, "réponse {rang}");
            assert_eq!(refus["error"], "ClientNotAllowed", "réponse {rang}");
        }

        // Une entrée sans générateur, origine acceptée : « introuvable », et non
        // un refus d'origine. Les deux issues se distinguent, et cette
        // distinction n'apprend rien qu'un `ListEntries` ne dise déjà par
        // `has_totp`.
        assert_eq!(recues[6]["error"], "EntryNotFound");

        // **Le code servi, à travers le relais, sur l'origine exacte.** C'est le
        // second secret qu'une classe `Browser` peut obtenir, et le seul cas des
        // quatre qui aboutit.
        let code = &recues[7];
        assert_eq!(code["ok"], true, "réponse inattendue : {code}");
        assert_eq!(code["kind"], "Totp");
        let chiffres = code["code"].as_str().expect("un code en chaîne");
        assert_eq!(chiffres.len(), 6, "code inattendu");
        assert!(
            chiffres.chars().all(|c| c.is_ascii_digit()),
            "code inattendu"
        );
        assert!(
            code["seconds_remaining"].as_u64().unwrap_or(99) <= 30,
            "délai inattendu : {code}"
        );
        // Et la graine ne traverse jamais le pont, sous aucune forme.
        assert!(
            !code.to_string().contains(GRAINE_ENTREE),
            "une graine TOTP a traversé le relais"
        );

        // Les trois refus du code, indistinguables entre eux comme ceux du
        // remplissage : cadre tiers, sommet non déclaré, aucune origine. Le
        // dernier est celui qui compte — c'est exactement la requête que
        // l'extension envoyait avant ce jalon, et l'agent y répondait par un code.
        for (rang, refus) in recues.iter().enumerate().take(11).skip(8) {
            assert_eq!(refus["ok"], false, "réponse {rang}");
            assert_eq!(refus["error"], "ClientNotAllowed", "réponse {rang}");
            assert!(
                !refus.to_string().contains(GRAINE_ENTREE),
                "réponse {rang} : une graine a fui dans un refus"
            );
        }

        assert_eq!(relais.fermer(), Some(0));
        return;
    }
}

/// Création d'une entrée depuis le navigateur, puis remplissage sur son origine.
///
/// Même rafale, et pour la même raison que le test ci-dessus : l'identifiant de
/// la nouvelle entrée n'étant connu qu'après la réponse, la seconde requête ne
/// peut pas partir avec la première — d'où les tentatives.
#[test]
fn une_entree_creee_depuis_le_navigateur_se_remplit() {
    let agent = AgentReel::demarrer();

    for tentative in 1..=5 {
        let mut relais = Relais::lancer(&[ORIGINE_AUTORISEE, "--instance-tag", &agent.etiquette]);
        agent.deverrouiller();

        relais.envoyer(
            r#"{"pont":1,"id":1,"kind":"CreateEntry","args":{"id":null,"kind":"Login",
                "title":"exemple.fr","username":"camille","urls":["https://exemple.fr"],
                "folder":null,"tags":[],
                "secret":{"password":"mot-de-passe-cree","note":null,"totp":null}}}"#,
        );
        let creee = relais.lire_reponse(1);
        if creee["error"] == "VaultLocked" {
            assert!(tentative < 5, "cinq tentatives verrouillées");
            continue;
        }
        assert_eq!(creee["ok"], true);
        assert_eq!(creee["kind"], "EntrySaved");
        // `entry_id`, et non `id` : le champ `id` d'une trame de réponse est
        // l'identifiant de corrélation (voir `pont::EntreeEcrite`).
        let nouvelle = creee["entry_id"].as_str().expect("identifiant de l'entrée");

        relais.envoyer(&format!(
            r#"{{"pont":1,"id":2,"kind":"FillCredential","args":{{"origin":"https://exemple.fr","id":"{nouvelle}","top_origin":"https://exemple.fr"}}}}"#
        ));
        let rempli = relais.lire_reponse(2);
        if rempli["error"] == "VaultLocked" {
            assert!(tentative < 5, "cinq tentatives verrouillées");
            continue;
        }
        assert_eq!(rempli["value"], "mot-de-passe-cree");
        assert_eq!(rempli["username"], "camille");
        assert_eq!(relais.fermer(), Some(0));
        return;
    }
}

/// Le verrouillage de l'agent doit atteindre l'extension **sans qu'elle ait rien
/// demandé** : c'est le seul chemin par lequel un événement poussé traverse le
/// relais, et il n'existe que parce qu'une seconde connexion lit le pipe en
/// permanence.
///
/// L'état porté par l'événement n'est pas vérifié : selon que le contrôle
/// d'inactivité a devancé le `lock` de l'autre client, c'est `Locked` ou
/// `SessionLocked`. Ce que ce test prouve est le chemin, pas la cause.
#[test]
fn un_evenement_pousse_par_l_agent_traverse_le_relais() {
    let agent = AgentReel::demarrer();
    let mut relais = Relais::lancer(&[ORIGINE_AUTORISEE, "--instance-tag", &agent.etiquette]);
    agent.deverrouiller();

    // Une première requête ouvre les connexions au pipe.
    relais.envoyer(r#"{"pont":1,"id":1,"kind":"Status","args":{}}"#);
    relais.lire_reponse(1);

    // Un autre client verrouille le coffre. Le relais, lui, n'a rien demandé.
    agent.parler("lock");

    let evenement = loop {
        let trame = relais.lire();
        if trame.get("id").is_none() {
            break trame;
        }
    };
    assert_eq!(evenement["event"], "StateChanged");
    assert!(
        evenement["state"] == "Locked" || evenement["state"] == "SessionLocked",
        "état inattendu : {evenement}"
    );

    // Et le coffre verrouillé refuse le remplissage, sans distinguer les états.
    relais.envoyer(&format!(
        r#"{{"pont":1,"id":2,"kind":"FillCredential","args":{{"origin":"https://github.com","id":"{ENTREE}","top_origin":"https://github.com"}}}}"#,
        ENTREE = agent.entree
    ));
    assert_eq!(relais.lire_reponse(2)["error"], "VaultLocked");
}
