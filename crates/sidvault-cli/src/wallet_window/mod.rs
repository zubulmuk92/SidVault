//! Fenêtre native (Win32/GDI) pour ajouter ou consulter un portefeuille
//! crypto — `sidvault add-wallet --fenetre` / `reveal-wallet-seed --fenetre`.
//!
//! Même raison d'être que `crate::recovery_kit` et
//! `sidvault_agent::win32::unlock_window` : la phrase mnémonique d'un
//! portefeuille a la gravité du mot de passe maître (perte irrécupérable,
//! pas de « changer » possible), donc `docs/design.md` §7.1 lui applique la
//! même règle — jamais dans un processus qui embarque un moteur de rendu
//! web, jamais transmise à l'agent.
//!
//! # Différence avec `recovery_kit` : pas de fil séparé
//!
//! Le kit de récupération tourne sur son propre fil pendant que le
//! terminal continue de dialoguer (la confirmation de création doit rester
//! lisible pendant la saisie). Ici, `--fenetre` est **toute la raison
//! d'être** de cette invocation du processus : la fenêtre s'affiche,
//! bloque jusqu'à sa fermeture, et le processus se termine. Aucune
//! concurrence à gérer.
//!
//! # Découpage
//!
//! - [`ouverture`] : écran partagé, mot de passe maître + fichier-clé,
//!   ouvre le coffre en mode direct.
//! - [`ajout`] : écran du flux `add-wallet --fenetre`.
//! - [`revelation`] : écran du flux `reveal-wallet-seed --fenetre`.

pub mod ajout;
pub mod ouverture;
pub mod revelation;
