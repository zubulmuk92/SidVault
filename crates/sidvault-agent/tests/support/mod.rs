//! Harnais partagé par les tests de bout en bout : lancement d'un vrai
//! agent, script du client de test, appel du CLI (`docs/j2a-spec.md` §9).

#![allow(dead_code)]

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Répertoire de sortie de cargo contenant tous les binaires du workspace —
/// `target\debug\` ou `target\release\`, jamais `target\debug\deps\` où
/// vivent les binaires de test à nom suffixé d'un hachage
/// (`docs/j2a-spec.md` §4.2.1, §9.1).
pub fn target_dir() -> PathBuf {
    let exe = std::env::current_exe().expect("chemin de l'exécutable de test");
    // `.../target/debug/deps/end_to_end-<hachage>.exe` -> `.../target/debug`.
    exe.parent()
        .and_then(|p| p.parent())
        .expect("structure de répertoire de cargo inattendue")
        .to_path_buf()
}

/// Chemin d'un binaire du workspace que ce test va exécuter.
///
/// **Pourquoi ce test ne compile pas le binaire manquant lui-même.** Une
/// version antérieure se rabattait sur `cargo build --bin <nom>`. C'était
/// faux à deux titres. D'abord le dossier courant d'un test est celui de son
/// paquet, donc `--bin sidvault-testclient` était cherché parmi les cibles de
/// `sidvault-agent`, qui n'en a pas : `cargo test` sur un état neuf échouait
/// avec « no bin target named `sidvault-testclient` in default-run packages ».
/// Ensuite, et c'est plus grave, un `cargo build` lancé depuis un test exécuté
/// par `cargo test` attend le verrou du répertoire `target` que le cargo
/// extérieur détient déjà : corriger le nom du paquet aurait transformé un
/// échec immédiat en blocage indéfini.
///
/// Ce filet ne pouvait donc jamais fonctionner, et il masquait la vraie
/// dépendance : ces tests exigent que les binaires du workspace soient déjà
/// construits. La CI le fait explicitement avant d'appeler `cargo test`. En
/// local, le message ci-dessous donne la commande exacte.
pub fn binary_path(name: &str) -> PathBuf {
    let chemin = target_dir().join(format!("{name}.exe"));
    assert!(
        chemin.exists(),
        "{} est absent : ce test exécute de vrais binaires du workspace et ne les compile pas \
         lui-même. Lancez d'abord :\n    cargo build --workspace --all-features",
        chemin.display()
    );
    chemin
}

/// Étiquette d'instance unique pour isoler ce test des autres processus
/// agent en cours (`docs/j2a-implementation-plan.md`, décision 6).
pub fn unique_instance_tag() -> String {
    use std::sync::atomic::{AtomicU32, Ordering};
    static COMPTEUR: AtomicU32 = AtomicU32::new(0);
    let n = COMPTEUR.fetch_add(1, Ordering::Relaxed);
    format!("e2e{}-{n}", std::process::id())
}

/// SID de l'utilisateur courant, tel que l'agent le résout lui-même —
/// réutilisé ici pour construire le même nom de pipe côté test, sans
/// dupliquer la résolution Win32 dans `sidvault-testclient`.
pub fn current_user_sid() -> String {
    sidvault_agent::win32::security::current_user_sid_string().expect("résolution du SID courant")
}

/// Processus agent réel, tué à la destruction de cette valeur.
pub struct AgentProcess {
    enfant: Child,
    pub pipe_path: String,
    pub localappdata: tempfile::TempDir,
}

impl AgentProcess {
    /// Démarre un vrai agent, avec un `%LOCALAPPDATA%` isolé pour ne
    /// jamais toucher un coffre réel de la machine qui exécute les tests.
    ///
    /// Aucun coffre n'est déposé avant le démarrage : l'agent constate son
    /// absence à l'ouverture (état `NoVault`). Pour démarrer verrouillé sur
    /// un coffre existant, utiliser [`AgentProcess::start_with_vault`] —
    /// l'agent ne relit jamais le disque après son démarrage, un coffre
    /// écrit après coup n'aurait donc aucun effet observable.
    pub fn start(tag: &str) -> Self {
        Self::start_inner(tag, None)
    }

    /// Démarre un vrai agent après avoir déposé un coffre valide à
    /// l'emplacement qu'il lira à son démarrage.
    pub fn start_with_vault(tag: &str, password: &[u8], keyfile: &[u8]) -> Self {
        Self::start_inner(tag, Some((password, keyfile)))
    }

    fn start_inner(tag: &str, seed: Option<(&[u8], &[u8])>) -> Self {
        let localappdata = tempfile::tempdir().expect("répertoire temporaire pour LOCALAPPDATA");
        if let Some((password, keyfile)) = seed {
            write_vault_at(localappdata.path(), password, keyfile);
        }

        let sid = current_user_sid();
        let pipe_path = sidvault_agent::pipe::pipe_name(&sid, tag);

        let enfant = Command::new(binary_path("sidvault-agent"))
            .args(["--instance-tag", tag])
            .env("LOCALAPPDATA", localappdata.path())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("le binaire de l'agent doit démarrer");

        let agent = Self {
            enfant,
            pipe_path,
            localappdata,
        };
        agent.wait_until_pipe_ready(Duration::from_secs(10));
        agent
    }

    /// Chemin du coffre dans le `%LOCALAPPDATA%` isolé de cet agent — pour
    /// y déposer un coffre avant de le démarrer, ou en constater l'écriture
    /// après une opération.
    pub fn vault_path(&self) -> PathBuf {
        self.localappdata
            .path()
            .join("SidVault")
            .join("vault.svault")
    }

    /// Attend que le pipe accepte une connexion, par sondage — la
    /// connexion de sonde elle-même sera rejetée par la vérification de
    /// binaire (le processus de test ne figure pas au manifeste), ce qui
    /// est sans conséquence : le service crée une instance neuve après
    /// chaque connexion, acceptée ou non (`docs/j2a-spec.md` §4.1).
    fn wait_until_pipe_ready(&self, delai_max: Duration) {
        let debut = Instant::now();
        loop {
            if std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&self.pipe_path)
                .is_ok()
            {
                return;
            }
            if debut.elapsed() > delai_max {
                panic!("le pipe {} n'est jamais devenu disponible", self.pipe_path);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for AgentProcess {
    fn drop(&mut self) {
        let _ = self.enfant.kill();
        let _ = self.enfant.wait();
    }
}

/// Processus `sidvault-testclient` réel, piloté ligne à ligne par son
/// entrée standard (`docs/j2a-spec.md` §9.1).
pub struct TestClientProcess {
    enfant: Child,
    entree: std::process::ChildStdin,
    sortie: BufReader<std::process::ChildStdout>,
    /// Lignes `EVENT ...` rencontrées en chemin, dans l'ordre, pour les
    /// tests qui veulent vérifier la diffusion des événements.
    pub evenements_observes: Vec<String>,
}

impl TestClientProcess {
    /// Démarre le client et attend sa ligne `HELLO ok ...`.
    pub fn connect(pipe_path: &str) -> Self {
        let mut enfant = Command::new(binary_path("sidvault-testclient"))
            .arg(pipe_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("le client de test doit démarrer");

        let entree = enfant.stdin.take().unwrap();
        let sortie = BufReader::new(enfant.stdout.take().unwrap());
        let mut client = Self {
            enfant,
            entree,
            sortie,
            evenements_observes: Vec::new(),
        };

        let ligne = client.lire_ligne_utile();
        assert!(
            ligne.starts_with("HELLO ok"),
            "poignée de main inattendue : {ligne}"
        );
        client
    }

    fn lire_ligne_utile(&mut self) -> String {
        loop {
            let mut ligne = String::new();
            let n = self
                .sortie
                .read_line(&mut ligne)
                .expect("lecture de la sortie du client de test");
            assert!(
                n > 0,
                "le client de test a fermé sa sortie de façon inattendue"
            );
            let ligne = ligne.trim_end().to_owned();
            if let Some(etat) = ligne.strip_prefix("EVENT ") {
                self.evenements_observes.push(etat.to_owned());
                continue;
            }
            return ligne;
        }
    }

    /// Envoie une commande et renvoie sa ligne de réponse, en accumulant au
    /// passage toute ligne `EVENT` rencontrée avant elle.
    pub fn send(&mut self, commande: &str) -> String {
        writeln!(self.entree, "{commande}").expect("écriture vers le client de test");
        self.lire_ligne_utile()
    }

    /// Ferme proprement la session du client de test.
    pub fn quit(mut self) {
        let _ = writeln!(self.entree, "quit");
        let _ = self.enfant.wait();
    }
}

impl Drop for TestClientProcess {
    fn drop(&mut self) {
        let _ = self.enfant.kill();
        let _ = self.enfant.wait();
    }
}

/// Écrit un coffre valide directement à l'emplacement attendu par l'agent,
/// sans passer par le CLI — cette ossature suppose un coffre déjà présent,
/// la création par le pipe étant différée (voir le rapport de ce jalon).
///
/// **Doit être appelé avant le démarrage de l'agent** (voir
/// [`AgentProcess::start_with_vault`]) : l'agent lit l'état du coffre une
/// seule fois, à son démarrage, et ne rescanne jamais le disque ensuite —
/// c'est justement la propriété qui fait de lui le seul propriétaire de ce
/// fichier pendant toute sa durée de vie (`docs/j2a-spec.md` §4.4).
fn write_vault_at(localappdata: &Path, password: &[u8], keyfile: &[u8]) {
    use sidvault_core::crypto::kdf::Argon2Params;
    use sidvault_core::rng::TestRng;
    use sidvault_core::UnlockedVault;

    let params = Argon2Params {
        m_kib: 8192,
        t: 1,
        p: 1,
    };
    let mut rng = TestRng::new(1);
    let (mut coffre, _recuperation) =
        UnlockedVault::create(password, keyfile, params, 0, &mut rng).unwrap();
    let octets = coffre.serialize(&mut rng).unwrap();

    let chemin = localappdata.join("SidVault").join("vault.svault");
    std::fs::create_dir_all(chemin.parent().unwrap()).unwrap();
    std::fs::write(&chemin, &octets).unwrap();
}

/// Encode des octets en hexadécimal minuscule — pour transmettre le
/// fichier-clé en argument de ligne de commande au client de test.
pub fn hex(bytes: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(bytes)
}
