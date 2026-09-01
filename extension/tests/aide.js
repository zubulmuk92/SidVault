/*
 * Outils communs aux tests.
 *
 * Aucune dépendance : `node --test` suffit, et rien de ce répertoire n'exige
 * `npm install`. C'est délibéré — une extension qui garde un coffre ne devrait
 * pas faire entrer un arbre de dépendances pour se faire tester
 * (docs/design.md §9, dernier point).
 */

import nodeCrypto from "node:crypto";
import { readFileSync } from "node:fs";
import vm from "node:vm";

/**
 * Charge `src/contenu/modele-champs.js`, qui est un script **classique** et non
 * un module ES : c'est ce que Chrome exige d'un script de contenu.
 *
 * Le fichier est exécuté tel quel dans un contexte neuf, puis on y relit le nom
 * qu'il publie. Le test exerce donc exactement les octets que le navigateur
 * exécute, sans transformation intermédiaire — pas une copie compilée qui
 * pourrait dériver de l'original.
 */
export function chargerModeleChamps() {
  const chemin = new URL("../src/contenu/modele-champs.js", import.meta.url);
  const source = readFileSync(chemin, "utf8");
  const contexte = vm.createContext({});
  vm.runInContext(source, contexte, { filename: "modele-champs.js" });
  const modele = contexte.SidVaultModeleChamps;
  if (!modele) throw new Error("modele-champs.js n'a rien publié");
  return modele;
}

/**
 * Charge `src/contenu/generateur-mdp.js`, même script classique et même
 * principe que `chargerModeleChamps` ci-dessus : exécuté tel quel, dans un
 * contexte neuf. `crypto.getRandomValues` n'existe pas dans un contexte `vm`
 * nu — le contexte lui fournit celui de Node (`node:crypto`), qui l'implémente
 * de façon standard (Web Crypto), pour que le test exerce le même contrat que
 * celui qu'un vrai navigateur offre.
 */
export function chargerGenerateurMotDePasse() {
  const chemin = new URL("../src/contenu/generateur-mdp.js", import.meta.url);
  const source = readFileSync(chemin, "utf8");
  const contexte = vm.createContext({
    crypto: { getRandomValues: (tampon) => nodeCrypto.webcrypto.getRandomValues(tampon) },
  });
  vm.runInContext(source, contexte, { filename: "generateur-mdp.js" });
  const generateur = contexte.SidVaultGenerateurMotDePasse;
  if (!generateur) throw new Error("generateur-mdp.js n'a rien publié");
  return generateur;
}

/** Descripteur par défaut, que chaque test surcharge de ce qui l'intéresse. */
export function champ(surcharges = {}) {
  return {
    balise: "input",
    type: "text",
    autocomplete: "",
    nom: "",
    identifiant: "",
    placeholder: "",
    etiquette: "",
    titre: "",
    inputmode: "",
    maxlength: -1,
    visible: true,
    interactif: true,
    formulaire: "f:essai",
    indice: 0,
    ...surcharges,
  };
}

/** Numérote une suite de descripteurs dans l'ordre où ils sont donnés. */
export function formulaire(...champs) {
  return champs.map((c, i) => ({ ...c, indice: i }));
}

/** Charge le relevé de vrais formulaires. */
export function formulairesReels() {
  const chemin = new URL("./donnees/formulaires-reels.json", import.meta.url);
  return JSON.parse(readFileSync(chemin, "utf8"));
}
