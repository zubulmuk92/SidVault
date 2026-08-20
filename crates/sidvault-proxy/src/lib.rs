//! `sidvault-proxy` — le relais entre l'extension navigateur et l'agent.
//!
//! # Ce qu'il est, et à quel titre
//!
//! Le native messaging est le **seul** canal autorisé entre une extension et
//! un binaire local (`docs/design.md` §3). Le navigateur lance ce processus,
//! lui parle en JSON préfixé de sa longueur sur son entrée et sa sortie
//! standard, et le tue en se fermant. Le pipe de l'agent, lui, transporte du
//! CBOR préfixé de sa longueur (`docs/design.md` §5.3). Ce crate est la
//! traduction entre les deux, et rien d'autre.
//!
//! Sa classe de confiance est `Browser`, la plus restreinte des trois
//! (`docs/design.md` §5.2 point 3) : elle lui est attribuée par l'agent, par
//! empreinte, jamais déclarée par lui-même. Elle lui interdit `Unlock`,
//! `RevealSecret`, `DeleteEntry`, et ne lui ouvre `FillCredential` que pour
//! que l'agent — et lui seul — décide si l'origine autorise le remplissage.
//!
//! # Quatre propriétés qu'il faut pouvoir vérifier en lisant ce crate
//!
//! 1. **Il ne relaie pas pour n'importe qui.** Le navigateur passe l'origine
//!    de l'extension appelante en argument ; [`origine`] la confronte à une
//!    liste d'autorisation lue à côté du binaire. Une origine absente,
//!    illisible ou non listée est un **refus**, jamais un laissez-passer.
//! 2. **Il ne détient rien.** Aucune liste d'entrées, aucun identifiant,
//!    aucun mot de passe. Il sert une requête à la fois, si bien qu'une
//!    requête en vol n'existe que le temps d'un appel de fonction : « ne rien
//!    détenir » est ici une propriété de la forme du code, pas une discipline
//!    à tenir. Tout tampon ayant porté un secret est effacé (`zeroize`) dès
//!    l'écriture faite.
//! 3. **Aucune longueur annoncée n'est une instruction d'allocation.** Les
//!    quatre octets de préfixe viennent d'un pair non fiable :
//!    [`trame`] les confronte à un plafond **avant** toute allocation.
//! 4. **Aucun secret nulle part où il puisse être observé.** Pas de journal
//!    de contenu, pas de `Debug` d'un message, pas de valeur dans un texte
//!    d'erreur, pas de secret sur la ligne de commande. [`journal`] n'écrit
//!    que des phrases **constantes**, sans interpolation d'aucune sorte, ce
//!    qu'un test épingle.
//!
//! # Ce qu'il ne fait pas
//!
//! Il n'a **aucune décision de sécurité** à prendre sur le remplissage : il ne
//! compare aucune origine à aucune URL enregistrée, ne calcule aucun domaine
//! enregistrable, ne trie aucun candidat. Ce sont les deux origines déclarées
//! par l'extension qu'il transmet telles quelles, pour que
//! `sidvault_agent::origin` en juge (`docs/design.md` §6.1). La seule décision
//! qui lui appartienne est celle du point 1 ci-dessus : *à qui* il accepte de
//! servir de relais.

#![deny(unsafe_code)]
#![deny(clippy::all)]
#![warn(missing_docs)]

pub mod agent;
pub mod journal;
pub mod origine;
pub mod parent;
pub mod pont;
pub mod relais;
pub mod sid;
pub mod trame;
