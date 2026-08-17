/*
 * Quand proposer un enregistrement, et quoi proposer.
 *
 * Deux décisions, volontairement séparées parce qu'elles ne se prennent pas au
 * même endroit :
 *
 * 1. `evaluerSoumission` — côté script de contenu. Cette soumission porte-t-elle
 *    des identifiants qui valent une invite ? Ne connaît que la page.
 * 2. `decisionEnregistrement` — côté service worker. Création ou mise à jour ?
 *    Ne connaît que les métadonnées renvoyées par l'agent pour cette origine.
 *
 * Aucune des deux n'écrit quoi que ce soit. Rien n'est enregistré sans un clic
 * (docs/design.md §6.5).
 */

/** Décisions possibles. */
export const ACTIONS = Object.freeze({
  creation: "creation",
  miseAJour: "mise-a-jour",
  silence: "silence",
});

/**
 * Cette soumission mérite-t-elle une invite ?
 *
 * @param {{motDePasse?: unknown, identifiant?: unknown, remplissageIntact?: boolean}} observation
 *   `motDePasse` et `identifiant` sont les valeurs lues dans les champs au
 *   moment de la soumission. `remplissageIntact` vaut `true` lorsque SidVault
 *   vient de remplir ce formulaire et que l'utilisateur n'a rien modifié
 *   depuis.
 * @returns {{proposer: boolean, motif: string, identifiantManquant: boolean}}
 */
export function evaluerSoumission(observation) {
  const motDePasse = typeof observation?.motDePasse === "string" ? observation.motDePasse : "";
  const identifiant = typeof observation?.identifiant === "string" ? observation.identifiant.trim() : "";

  if (motDePasse.length === 0) {
    return { proposer: false, motif: "aucun-mot-de-passe", identifiantManquant: false };
  }

  // Un champ ne contenant que des espaces n'est pas un mot de passe : c'est un
  // champ vide sur lequel quelqu'un a appuyé sur la barre d'espace.
  if (motDePasse.trim().length === 0) {
    return { proposer: false, motif: "mot-de-passe-blanc", identifiantManquant: false };
  }

  // Ce que SidVault vient de remplir et que personne n'a touché depuis vient
  // déjà du coffre : le proposer à l'enregistrement serait proposer à
  // l'utilisateur de sauvegarder ce qu'il vient d'en sortir.
  //
  // Le test porte sur un drapeau, jamais sur une comparaison de mots de passe :
  // comparer exigerait de garder en mémoire le mot de passe rempli, ce qui est
  // exactement ce que l'extension s'interdit.
  if (observation?.remplissageIntact === true) {
    return { proposer: false, motif: "remplissage-intact", identifiantManquant: false };
  }

  return {
    proposer: true,
    motif: "identifiants-saisis",
    identifiantManquant: identifiant.length === 0,
  };
}

/**
 * Normalise un nom d'utilisateur pour la comparaison.
 *
 * Espaces extérieurs retirés et casse repliée. Rien de plus : ni suppression des
 * points d'une adresse Gmail, ni retrait d'un suffixe `+étiquette`. Deux
 * adresses que le site traite comme un même compte peuvent parfaitement être
 * deux comptes distincts ailleurs, et deviner ici produirait une mise à jour
 * qui écrase le mot de passe d'un autre compte.
 */
function normaliser(nom) {
  return typeof nom === "string" ? nom.trim().toLowerCase() : "";
}

/**
 * Création ou mise à jour ?
 *
 * @param {{identifiant?: unknown, entreesDeLOrigine?: Array<object>}} contexte
 *   `entreesDeLOrigine` ne contient que les entrées dont l'origine correspond
 *   **exactement** à celle de la page.
 * @returns {{action: string, idExistant: string|null, motif: string, homonymesMultiples: boolean}}
 */
export function decisionEnregistrement(contexte) {
  const identifiant = normaliser(contexte?.identifiant);
  const entrees = Array.isArray(contexte?.entreesDeLOrigine) ? contexte.entreesDeLOrigine : [];

  // Sans nom d'utilisateur, il n'y a personne à mettre à jour : une connexion en
  // deux étapes a laissé le nom sur la page précédente, et deviner lequel des
  // comptes de cette origine était visé serait une mise à jour au hasard.
  if (identifiant.length === 0) {
    return {
      action: ACTIONS.creation,
      idExistant: null,
      motif: "identifiant-absent",
      homonymesMultiples: false,
    };
  }

  const homonymes = entrees.filter((e) => normaliser(e?.username) === identifiant);

  if (homonymes.length === 0) {
    return {
      action: ACTIONS.creation,
      idExistant: null,
      motif: "identifiant-inconnu-pour-cette-origine",
      homonymesMultiples: false,
    };
  }

  // Plus d'une entrée porte ce nom d'utilisateur pour cette origine. La première
  // est proposée, mais le drapeau existe pour que l'invite le dise : mettre à
  // jour l'une des deux au hasard sans le signaler serait le pire des trois
  // comportements possibles.
  //
  // **Le cas « identifiant et mot de passe identiques → silence total » de
  // docs/design.md §6.5 ne peut pas être décidé ici, et il ne le sera jamais
  // depuis l'extension.** Il exige de comparer le mot de passe saisi à celui du
  // coffre, donc de lire celui du coffre, donc `RevealSecret` — refusé à la
  // classe `Browser` par construction (`crates/sidvault-proto/src/policy.rs`).
  // C'est l'agent, seul détenteur des deux valeurs, qui doit reconnaître une
  // mise à jour sans effet et n'écrire ni ne journaliser rien. L'extension
  // propose donc la mise à jour, et cette limite est documentée plutôt que
  // contournée par une capacité que la classe `Browser` n'aura pas.
  return {
    action: ACTIONS.miseAJour,
    idExistant: String(homonymes[0]?.id ?? ""),
    motif: "identifiant-connu-pour-cette-origine",
    homonymesMultiples: homonymes.length > 1,
  };
}
