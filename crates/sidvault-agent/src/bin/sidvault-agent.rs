//! Binaire de l'agent résident.
//!
//! Toute la logique vit dans la bibliothèque `sidvault_agent` : ce fichier
//! ne fait que transmettre les arguments et le code de sortie.

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    sidvault_agent::run::main(args)
}
