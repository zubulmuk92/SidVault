//! Binaire du relais de native messaging.
//!
//! Toute la logique vit dans la bibliothèque `sidvault_proxy` : ce fichier ne
//! fait que lui donner les vrais flux du processus et traduire son issue en
//! code de sortie. C'est ce qui permet d'exercer le relais entier sur des flux
//! en mémoire, sans navigateur.
//!
//! **Aucune trace sur la sortie standard**, jamais : c'est le canal du
//! protocole, et une seule ligne de bienvenue y corromprait la première trame.

use std::io::Write;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

use sidvault_proxy::relais::{self, Issue};

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let configuration = relais::preparer(&arguments);

    // `stdin().lock()` plutôt que `stdin()` : une poignée exclusive évite le
    // verrou repris à chaque lecture, et ce processus n'a qu'un lecteur.
    let entree = std::io::stdin().lock();
    let sortie: Arc<Mutex<dyn Write + Send>> = Arc::new(Mutex::new(std::io::stdout()));

    match relais::servir(entree, sortie, configuration) {
        // Le navigateur s'est fermé : c'est la fin normale de ce processus.
        Issue::FluxTermine => ExitCode::SUCCESS,
        // Une violation de trame ou une sortie fermée. Le navigateur ne lit pas
        // ce code, mais un propriétaire qui lance ce binaire à la main, si.
        Issue::TrameRefusee | Issue::SortieFermee => ExitCode::FAILURE,
    }
}
