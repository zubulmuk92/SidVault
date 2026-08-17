/*
 * Déclenchement et nature de la proposition d'enregistrement (docs/design.md
 * §6.5).
 */

import { strict as assert } from "node:assert";
import { describe, it } from "node:test";

import { ACTIONS, decisionEnregistrement, evaluerSoumission } from "../src/commun/regles-enregistrement.js";

describe("faut-il proposer ?", () => {
  it("propose dès qu'un mot de passe a été saisi", () => {
    const r = evaluerSoumission({ identifiant: "camille", motDePasse: "s3cret" });
    assert.equal(r.proposer, true);
    assert.equal(r.identifiantManquant, false);
  });

  it("propose sans identifiant, en le signalant", () => {
    // Connexion en deux étapes : le nom est resté sur la page précédente.
    const r = evaluerSoumission({ identifiant: "", motDePasse: "s3cret" });
    assert.equal(r.proposer, true);
    assert.equal(r.identifiantManquant, true);
  });

  it("ne propose rien sans mot de passe", () => {
    assert.equal(evaluerSoumission({ identifiant: "camille", motDePasse: "" }).proposer, false);
    assert.equal(evaluerSoumission({ identifiant: "camille" }).proposer, false);
    assert.equal(evaluerSoumission({}).proposer, false);
    assert.equal(evaluerSoumission(null).proposer, false);
  });

  it("ne prend pas des espaces pour un mot de passe", () => {
    const r = evaluerSoumission({ identifiant: "camille", motDePasse: "   " });
    assert.equal(r.proposer, false);
    assert.equal(r.motif, "mot-de-passe-blanc");
  });

  it("se tait quand SidVault vient de remplir et que rien n'a été touché depuis", () => {
    const r = evaluerSoumission({
      identifiant: "camille",
      motDePasse: "s3cret",
      remplissageIntact: true,
    });
    assert.equal(r.proposer, false);
    assert.equal(r.motif, "remplissage-intact");
  });

  it("propose de nouveau dès que l'utilisateur a modifié un champ après le remplissage", () => {
    const r = evaluerSoumission({
      identifiant: "camille",
      motDePasse: "s3cret-modifie",
      remplissageIntact: false,
    });
    assert.equal(r.proposer, true);
  });

  it("ne se fie qu'à un drapeau, jamais à un mot de passe mémorisé", () => {
    // Deux mots de passe différents, même verdict : la fonction ne compare rien,
    // parce que comparer exigerait de garder le mot de passe rempli en mémoire.
    const a = evaluerSoumission({ identifiant: "c", motDePasse: "aaa", remplissageIntact: true });
    const b = evaluerSoumission({ identifiant: "c", motDePasse: "bbb", remplissageIntact: true });
    assert.deepEqual(a, b);
  });
});

describe("création ou mise à jour ?", () => {
  const entree = (id, username) => ({ id, username, urls: ["https://exemple.fr"] });

  it("propose une création quand l'identifiant est inconnu pour cette origine", () => {
    const d = decisionEnregistrement({
      identifiant: "camille",
      entreesDeLOrigine: [entree("1", "paul")],
    });
    assert.equal(d.action, ACTIONS.creation);
    assert.equal(d.idExistant, null);
  });

  it("propose une mise à jour, jamais un doublon, quand l'identifiant est connu", () => {
    const d = decisionEnregistrement({
      identifiant: "camille",
      entreesDeLOrigine: [entree("1", "paul"), entree("2", "camille")],
    });
    assert.equal(d.action, ACTIONS.miseAJour);
    assert.equal(d.idExistant, "2");
    assert.equal(d.homonymesMultiples, false);
  });

  it("compare les identifiants sans tenir compte de la casse ni des espaces", () => {
    const d = decisionEnregistrement({
      identifiant: "  Camille@Exemple.FR ",
      entreesDeLOrigine: [entree("7", "camille@exemple.fr")],
    });
    assert.equal(d.action, ACTIONS.miseAJour);
    assert.equal(d.idExistant, "7");
  });

  it("ne devine pas l'équivalence de deux adresses que le site traite pareil", () => {
    // `camille+site@` et `camille@` peuvent être deux comptes distincts ailleurs.
    // Deviner ici écraserait le mot de passe de l'autre.
    const d = decisionEnregistrement({
      identifiant: "camille+site@exemple.fr",
      entreesDeLOrigine: [entree("1", "camille@exemple.fr")],
    });
    assert.equal(d.action, ACTIONS.creation);
  });

  it("signale plusieurs homonymes plutôt que d'en choisir un en silence", () => {
    const d = decisionEnregistrement({
      identifiant: "camille",
      entreesDeLOrigine: [entree("1", "camille"), entree("2", "camille")],
    });
    assert.equal(d.action, ACTIONS.miseAJour);
    assert.equal(d.idExistant, "1");
    assert.equal(d.homonymesMultiples, true);
  });

  it("propose une création, jamais une mise à jour au hasard, sans identifiant", () => {
    const d = decisionEnregistrement({
      identifiant: "",
      entreesDeLOrigine: [entree("1", "camille"), entree("2", "paul")],
    });
    assert.equal(d.action, ACTIONS.creation);
    assert.equal(d.idExistant, null);
    assert.equal(d.motif, "identifiant-absent");
  });

  it("traite une liste absente comme une origine sans entrée", () => {
    for (const valeur of [undefined, null, "x", 3]) {
      const d = decisionEnregistrement({ identifiant: "camille", entreesDeLOrigine: valeur });
      assert.equal(d.action, ACTIONS.creation, String(valeur));
    }
    assert.equal(decisionEnregistrement(null).action, ACTIONS.creation);
  });

  it("ne rend jamais l'action « silence » : ce cas n'est pas décidable ici", () => {
    // docs/design.md §6.5 prévoit le silence total quand identifiant et mot de
    // passe sont déjà ceux du coffre. Le décider exige de lire le mot de passe
    // stocké, donc `RevealSecret`, refusé à la classe `Browser`. C'est donc
    // l'agent qui doit reconnaître une mise à jour sans effet, et ce test
    // épingle la limite pour qu'elle ne soit pas oubliée.
    const d = decisionEnregistrement({
      identifiant: "camille",
      entreesDeLOrigine: [entree("1", "camille")],
    });
    assert.notEqual(d.action, ACTIONS.silence);
    assert.equal(d.action, ACTIONS.miseAJour);
  });
});
