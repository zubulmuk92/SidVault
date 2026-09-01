/*
 * Générateur de mot de passe local (`src/contenu/generateur-mdp.js`).
 *
 * Reproduit les propriétés déjà vérifiées côté Rust
 * (`crates/sidvault-core/src/generator/password.rs`) : longueur exacte, au
 * moins un caractère par classe activée, aucun caractère ambigu quand on les
 * exclut, refus propre plutôt qu'une valeur creuse quand les options ne
 * décrivent rien de tirable.
 */

import { strict as assert } from "node:assert";
import { describe, it } from "node:test";

import { chargerGenerateurMotDePasse } from "./aide.js";

const { generer, LONGUEUR_DEFAUT, LONGUEUR_MAX } = chargerGenerateurMotDePasse();

describe("génération d'un mot de passe", () => {
  it("respecte la longueur par défaut sans options", () => {
    for (let i = 0; i < 50; i += 1) {
      assert.equal(generer().length, LONGUEUR_DEFAUT);
    }
  });

  it("respecte une longueur demandée", () => {
    for (const longueur of [4, 8, 20, 64, 128]) {
      assert.equal(generer({ longueur }).length, longueur);
    }
  });

  it("porte au moins un caractère de chaque classe activée", () => {
    for (let i = 0; i < 100; i += 1) {
      const mdp = generer({ longueur: 24 });
      assert.match(mdp, /[a-z]/, mdp);
      assert.match(mdp, /[A-Z]/, mdp);
      assert.match(mdp, /[0-9]/, mdp);
      assert.match(mdp, /[!#$%&()*+,\-./:;<=>?@[\]^_{|}~]/, mdp);
    }
  });

  it("n'utilise que les classes activées", () => {
    for (let i = 0; i < 50; i += 1) {
      const mdp = generer({
        longueur: 16,
        majuscules: false,
        chiffres: false,
        symboles: false,
      });
      assert.match(mdp, /^[a-z]+$/, mdp);
    }
  });

  it("écarte les caractères ambigus sur demande", () => {
    for (let i = 0; i < 100; i += 1) {
      const mdp = generer({ longueur: 30, exclureAmbigus: true });
      for (const c of "0O1lI|") {
        assert.ok(!mdp.includes(c), `« ${c} » trouvé dans ${mdp}`);
      }
    }
  });

  it("refuse une longueur plus courte que le nombre de classes activées", () => {
    assert.equal(generer({ longueur: 2 }), null);
  });

  it("refuse une longueur au-delà du maximum, comme le générateur qu'il reproduit", () => {
    // `sidvault-core::generator::password` refuse `length > LONGUEUR_MAX` (1024)
    // et rend `InvalidGeneratorParams`. Diverger sur ce que ce fichier
    // **refuse** serait diverger comme sur ce qu'il produit.
    assert.equal(LONGUEUR_MAX, 1024);
    assert.equal(generer({ longueur: LONGUEUR_MAX }).length, LONGUEUR_MAX);
    assert.equal(generer({ longueur: LONGUEUR_MAX + 1 }), null);
    assert.equal(generer({ longueur: 100_000 }), null);
  });

  it("refuse quand aucune classe n'est activée", () => {
    assert.equal(
      generer({ minuscules: false, majuscules: false, chiffres: false, symboles: false }),
      null,
    );
  });

  it("ne tire jamais deux fois la même valeur sur un grand échantillon", () => {
    // Pas une preuve d'aléa — un filet contre un générateur qui rendrait
    // toujours la même chaîne par erreur de câblage.
    const valeurs = new Set();
    for (let i = 0; i < 200; i += 1) valeurs.add(generer({ longueur: 20 }));
    assert.equal(valeurs.size, 200);
  });
});
