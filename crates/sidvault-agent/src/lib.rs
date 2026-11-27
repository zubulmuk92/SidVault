//! `sidvault-agent` — processus résident détenant seul le coffre déverrouillé
//! et toute l'entrée-sortie fichier (`docs/j2a-spec.md`).
//!
//! # Ossature réduite (« spine »)
//!
//! Ce crate implémente la **colonne vertébrale** du jalon J2a, pas les
//! trente-deux tâches de `docs/j2a-implementation-plan.md` : la machine à
//! états, le serveur de pipe sécurisé, l'acteur unique, et le sous-ensemble
//! de messages nécessaire à un cycle complet déverrouillage → liste →
//! révélation → verrouillage, prouvé de bout en bout par
//! `sidvault-testclient`.
//!
//! **Délibérément différé**, pour que l'absence ne passe pas pour un oubli :
//! les messages `CreateVault`, `ConfirmVaultCreation`, `CopyToClipboard`,
//! `AddKeyslot`, `RemoveKeyslot`, `ChangeMasterPassword` et
//! `RenewRecoveryKey`, ainsi que leurs conséquences directes — l'état
//! « création en attente », le profil Argon2 négocié, la détection de conflit
//! d'écriture et le pipelining des requêtes. La création de coffre reste donc du
//! ressort du CLI en mode direct.
//!
//! **Livré depuis** : `RequestUnlockWindow` et la fenêtre de déverrouillage
//! native qu'il fait apparaître (`crate::unlock_prompt`,
//! `crate::win32::unlock_window`). C'est ce message, et lui seul, qui donne
//! une voie de déverrouillage à un client qui linke un moteur de rendu web —
//! interdit de porter le mot de passe maître par `docs/design.md` §7.1.
//!
//! **Livré depuis, aussi** : la **limitation de débit des tentatives de
//! déverrouillage** (`crate::throttle`), qui retire à cette fenêtre son rôle
//! d'oracle de devinage en ligne contre le mot de passe maître. Le compteur vit
//! dans l'acteur, donc survit à la fermeture de la fenêtre, et il est partagé par
//! les trois voies de déverrouillage. Et le message **`RevealTotpConfig`**
//! (`crate::totp_uri`), qui rend enfin lisibles les paramètres d'un générateur
//! TOTP existant : sans lui, éditer une entrée à générateur revenait à réécrire
//! celui-ci aux valeurs par défaut de la RFC, donc à casser silencieusement un
//! générateur importé à huit chiffres ou en SHA-256.
//!
//! **Livré depuis, aussi** : l'**icône de barre système** (`crate::tray`,
//! `crate::win32::tray`), qui fait apparaître cette même fenêtre sans qu'aucun
//! client ne la demande, verrouille sur commande, lance la fenêtre de bureau
//! depuis la racine de confiance du manifeste, et rend enfin l'agent visible —
//! il démarrait jusqu'ici sans fenêtre, sans console et sans aucun signe de
//! vie. Et le message **`FillCredential`** (`crate::origin`), moitié serveur du
//! remplissage automatique : la seule voie par laquelle un client de classe
//! `Browser` obtient un identifiant en clair, et seulement pour une entrée dont
//! l'origine enregistrée correspond exactement à l'origine de la page.
//!
//! `panic = "abort"` en profil release (`docs/design.md` §8) : un fichier de
//! vidage mémoire contiendrait la clé de coffre en clair. Ce crate ne
//! contient donc aucun `catch_unwind`, et le codec de `sidvault-proto` est
//! prouvé total par fuzzing plutôt que protégé par une interception.

#![deny(clippy::all)]
#![warn(missing_docs)]

pub mod actor;
pub mod clock;
pub mod convert;
pub mod dispatch;
pub mod export;
pub mod hello;
pub mod idle;
pub mod journal;
pub mod lock;
pub mod manifest;
pub mod origin;
pub mod pipe;
pub mod run;
pub mod store;
pub mod throttle;
pub mod totp_uri;
pub mod tray;
pub mod unlock_prompt;
pub mod verify;
pub mod win32;

pub use actor::{ActorConfig, ActorHandle};
