/*
 * Ce que le service worker a le droit de dire à une page — et rien d'autre.
 *
 * ┌────────────────────────────────────────────────────────────────────────┐
 * │ Un message construit ici ne peut pas porter de secret. Ce n'est pas    │
 * │ une convention, c'est la forme du code : il n'existe aucun paramètre   │
 * │ par lequel un secret entrerait.                                        │
 * └────────────────────────────────────────────────────────────────────────┘
 *
 * **Le défaut que ce fichier existe pour rendre impossible.** Une version
 * antérieure du service worker envoyait à la page des messages que l'appelant
 * fournissait tels quels, et l'un d'eux — `remplir` — portait un mot de passe en
 * clair. Le même envoi servait au repli « si le cadre principal se tait, parle à
 * tous les cadres », c'est-à-dire `chrome.tabs.sendMessage(tabId, message)` sans
 * `frameId` : dès que le cadre principal ne pouvait pas agir, l'identifiant
 * partait vers le script de contenu de **chaque** cadre de l'onglet, cadres
 * d'origine tierce compris. Rien n'y était rempli et le monde isolé empêchait la
 * page de le lire, mais le secret était recopié dans N contextes attachés à des
 * origines que le propriétaire du coffre n'a jamais visées, ce que
 * docs/design.md §6.2 point 4 refuse.
 *
 * La correction est un renversement du sens de circulation : le service worker
 * n'envoie plus qu'une **autorisation sans secret**, et le cadre qui est à la
 * fois autorisé et capable réclame le secret, qu'il reçoit comme réponse à sa
 * propre demande. Ce fichier tient l'autre moitié : il rend structurellement
 * impossible de faire repasser un secret par l'envoi vers la page.
 *
 * Trois choses le garantissent :
 *
 *  1. **une liste blanche de sujets.** `SUJETS_DE_CADRE` en compte quatre, et
 *     `remplir` n'en fait pas partie. Un sujet inconnu lève ;
 *  2. **des gabarits fermés.** Le message rendu est construit champ par champ,
 *     depuis un gabarit figé. Un champ que l'appelant ajoute — `charge`,
 *     `motDePasse`, `code` — n'est pas recopié : il n'existe nulle part dans le
 *     gabarit, donc il disparaît ;
 *  3. **des valeurs contraintes.** Chaque champ a une forme : une origine https,
 *     un identifiant d'entrée de 32 chiffres hexadécimaux — la forme que
 *     `sidvault_agent::convert::entry_id_to_hex` produit —, un jeton de 32
 *     chiffres hexadécimaux, un genre pris dans `GENRES`. Rien d'autre ne passe.
 *
 * Et une quatrième, qui n'est pas dans ce fichier mais dans son unique appelant :
 * `service.js` ne nomme `chrome.tabs.sendMessage` qu'à un seul endroit, et cet
 * endroit passe par `messagePourCadre` avant d'envoyer. `tests/vers-la-page.test.js`
 * échoue si cela cesse d'être vrai.
 */

import { GENRES, SUJETS_DE_CADRE } from "../commun/protocole.js";

/**
 * Refus de construire un message.
 *
 * Ne porte qu'un motif choisi dans ce fichier — jamais la valeur refusée. Une
 * exception qui recopierait ce qu'elle refuse serait exactement la fuite que
 * l'exception existe pour empêcher, puisqu'une trace de pile se lit dans une
 * console.
 */
export class MessageInterdit extends Error {
  constructor(motif) {
    super(`message vers la page refusé : ${motif}`);
    this.name = "MessageInterdit";
    this.motif = motif;
  }
}

/**
 * Origine admise dans un message vers un cadre.
 *
 * Uniquement une origine https canonique — schéma, hôte, port éventuel — telle
 * que `origineDeLOnglet` la produit. Pas de chemin, pas de requête, pas
 * d'identifiant d'URL, pas d'espace. Un hôte est de l'ASCII (l'API URL a déjà
 * fait le punycode) ou un littéral IPv6 entre crochets.
 */
const ORIGINE = /^https:\/\/(?:[a-z0-9._-]+|\[[0-9a-f:.]+\])(?::[0-9]{1,5})?$/;

/** Identifiant d'entrée : 32 chiffres hexadécimaux, la forme de l'agent. */
const IDENTIFIANT_ENTREE = /^[0-9a-fA-F]{32}$/;

/** Jeton d'autorisation : 128 bits en hexadécimal (`autorisations.js`). */
const JETON = /^[0-9a-f]{32}$/;

function origine(valeur) {
  if (typeof valeur !== "string" || valeur.length > 260 || !ORIGINE.test(valeur)) {
    throw new MessageInterdit("origine-hors-forme");
  }
  return valeur;
}

function identifiantEntree(valeur) {
  if (typeof valeur !== "string" || !IDENTIFIANT_ENTREE.test(valeur)) {
    throw new MessageInterdit("identifiant-hors-forme");
  }
  return valeur;
}

function jeton(valeur) {
  if (typeof valeur !== "string" || !JETON.test(valeur)) {
    throw new MessageInterdit("jeton-hors-forme");
  }
  return valeur;
}

function genre(valeur) {
  if (valeur !== GENRES.identifiant && valeur !== GENRES.codeUnique) {
    throw new MessageInterdit("genre-hors-liste");
  }
  return valeur;
}

/**
 * Gabarits, un par sujet. **Toute la surface de ce module est ici.**
 *
 * Chaque gabarit énumère ses champs. Aucun ne lit `details` ailleurs que dans les
 * champs qu'il nomme, donc aucun champ surnuméraire ne survit à la construction.
 */
const GABARITS = Object.freeze({
  [SUJETS_DE_CADRE.sonder]: (details) => ({
    sujet: SUJETS_DE_CADRE.sonder,
    origineAttendue: origine(details.origineAttendue),
  }),

  [SUJETS_DE_CADRE.diagnostic]: (details) => ({
    sujet: SUJETS_DE_CADRE.diagnostic,
    origineAttendue: origine(details.origineAttendue),
  }),

  /*
   * « Tu peux réclamer de quoi remplir l'entrée <id> », et pas davantage. Le
   * jeton n'est pas un secret au sens du coffre : il ne vaut que pour cet onglet,
   * cette entrée, ce genre, un seul usage et dix secondes, et le service worker
   * revérifie l'origine de qui le présente contre ce que le navigateur en dit
   * (`autorisations.js`). Un cadre d'origine tierce qui le reçoit par la diffusion
   * n'en tire donc rien.
   */
  [SUJETS_DE_CADRE.autoriser]: (details) => ({
    sujet: SUJETS_DE_CADRE.autoriser,
    origineAttendue: origine(details.origineAttendue),
    genre: genre(details.genre),
    idEntree: identifiantEntree(details.idEntree),
    jeton: jeton(details.jeton),
  }),

  /*
   * « Une proposition d'enregistrement attend dans cet onglet », et **rien
   * d'autre** : ce gabarit n'a aucun champ, et c'est délibéré.
   *
   * Le cadre de premier niveau, réveillé par ce message sur la page qui suit une
   * connexion, réclame ensuite le contenu de la proposition et le reçoit en
   * réponse à sa propre demande. Ce détour n'est pas une politesse envers ce
   * fichier : le contenu comprend le nom d'utilisateur saisi, et un champ où
   * écrire une chaîne libre serait précisément le champ par lequel un mot de
   * passe pourrait un jour repartir vers une page. Ici il n'y a pas de champ, donc
   * pas de question.
   *
   * `details` n'est pas lu. La ligne l'ignore explicitement plutôt que d'omettre
   * le paramètre, pour que les quatre gabarits gardent la même signature.
   */
  [SUJETS_DE_CADRE.proposition]: () => ({
    sujet: SUJETS_DE_CADRE.proposition,
  }),
});

/**
 * Construit un message destiné aux cadres d'une page.
 *
 * @param {string} sujet un des quatre de `SUJETS_DE_CADRE`.
 * @param {object} details valeurs des champs du gabarit.
 * @returns {object} message figé, sans aucun champ hors gabarit.
 * @throws {MessageInterdit} sujet hors liste, ou valeur hors forme.
 */
export function messagePourCadre(sujet, details = {}) {
  const gabarit = GABARITS[sujet];
  if (typeof gabarit !== "function" || !Object.hasOwn(GABARITS, sujet)) {
    throw new MessageInterdit("sujet-hors-liste");
  }
  return Object.freeze(gabarit(details ?? {}));
}

/** Sujets constructibles, pour les tests et la lecture. */
export const SUJETS_CONSTRUCTIBLES = Object.freeze(Object.keys(GABARITS));
