/*
 * L'origine de l'onglet part bien vers l'agent sur `ListEntries`.
 *
 * `docs/extension.md` §12 documentait l'absence de tri côté agent comme un
 * écart connu, et `ARGS_LISTE` était une constante figée — délibérément, sans
 * champ d'origine — pour ne pas inventer un contrat que le relais aurait dû
 * ignorer. Depuis que `ListArgs` porte `origin`
 * (`crates/sidvault-proto/src/message.rs`), cette constante ne peut plus être
 * figée : l'origine varie par onglet, donc `service.js` doit la calculer à
 * chaque appel plutôt que de la lire une fois pour toutes au chargement du
 * module.
 *
 * Ce fichier suit le même principe que `vers-la-page.test.js` : une garde qui
 * lit la source plutôt qu'un test comportemental fragile. La raison est
 * propre à ce cas — `extension/src/commun/origine.js::classerEntrees`
 * recalcule le tri en clair côté extension à partir des URLs brutes, donc son
 * résultat est le même que l'agent ait ou non déjà filtré ; un test qui
 * n'observerait que ce résultat ne distinguerait pas un envoi d'origine
 * correct d'un oubli. Ce que ce fichier vérifie est donc, à dessein, la
 * source elle-même : la constante figée sans origine n'existe plus, et les
 * trois appels à `ListEntries` passent bien par un calcul qui la porte.
 */

import { strict as assert } from "node:assert";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, it } from "node:test";

const RACINE = fileURLToPath(new URL("..", import.meta.url));

function sansCommentaires(source) {
  return source
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .split(/\r?\n/)
    .filter((ligne) => !/^\s*\/\//.test(ligne))
    .join("\n");
}

function sourceDuServiceWorker() {
  return sansCommentaires(
    readFileSync(path.join(RACINE, "src", "arriere-plan", "service.js"), "utf8"),
  );
}

describe("service.js déclare l'origine sur ListEntries", () => {
  it("n'a plus de constante ARGS_LISTE figée sans champ d'origine", () => {
    const source = sourceDuServiceWorker();
    assert.equal(
      source.includes("ARGS_LISTE"),
      false,
      "la constante figée d'avant `ListArgs::origin` ne devrait plus exister",
    );
  });

  it("expose une fonction `argsListe` qui porte le champ `origin`", () => {
    const source = sourceDuServiceWorker();
    assert.match(source, /function argsListe\(origine\)/);
    // Le champ existe et sa valeur dépend du paramètre — jamais une chaîne
    // fixe, qui trahirait un oubli déguisé en fonction.
    const debut = source.indexOf("function argsListe(origine)");
    const fin = source.indexOf("}", debut);
    const corps = source.slice(debut, fin + 1);
    assert.match(corps, /origin:\s*typeof origine === "string" \? origine : ""/);
  });

  it("appelle `ListEntries` par `argsListe(...)` aux quatre points d'usage, jamais par une constante nue", () => {
    const source = sourceDuServiceWorker();

    // Les quatre fonctions qui demandent la liste des entrées à l'agent.
    for (const fonction of [
      "etatComplet",
      "decisionPourLOrigine",
      // L'écriture d'une proposition, commune à l'invite de la page
      // (`enregistrer`) et à la fenêtre de l'extension.
      "ecrireLaProposition",
      "candidatsRemplissageRapide",
    ]) {
      const debut = source.indexOf(`async function ${fonction}(`);
      assert.notEqual(debut, -1, `fonction introuvable : ${fonction}`);
      const finDeLaZone = source.indexOf("\nasync function ", debut + 1);
      const zone = source.slice(debut, finDeLaZone === -1 ? source.length : finDeLaZone);
      assert.match(
        zone,
        /REQUETES\.listerEntrees,\s*argsListe\(/,
        `${fonction} devrait demander ListEntries via argsListe(...)`,
      );
    }

    // Quatre occurrences en tout : aucun cinquième site oublié, aucun appel
    // resté sur l'ancienne constante.
    const occurrences = (source.match(/REQUETES\.listerEntrees,\s*argsListe\(/g) ?? []).length;
    assert.equal(occurrences, 4, `nombre d'appels inattendu : ${occurrences}`);
  });
});
