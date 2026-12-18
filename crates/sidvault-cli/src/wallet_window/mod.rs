//! Fenêtre native (Win32/GDI) pour ajouter, consulter ou vérifier un
//! portefeuille crypto — `sidvault add-wallet --fenetre`,
//! `reveal-wallet-seed --fenetre`, `verify-wallet-seed --fenetre`.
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
//! - [`verification`] : écran du flux `verify-wallet-seed --fenetre` — le
//!   seul des trois écrans de flux qui n'écrit rien, ni coffre ni fichier de
//!   graines (`ouverture` non plus, mais il ne fait rien d'autre
//!   qu'ouvrir : ce n'est pas un écran de flux).
//! - `win32` : les fondations Win32 que les quatre partagent (création de
//!   contrôles, police, lecture et écriture de texte, mise au premier plan).
//!   **Privé** : c'est un détail d'implémentation de ce module tree, pas une
//!   bibliothèque — voir son en-tête pour ce qui y entre et ce qui n'y entre
//!   pas.

pub mod ajout;
pub mod confirmation;
pub mod nouveau_mot_de_passe;
pub mod ouverture;
pub mod revelation;
pub mod verification;
mod win32;
