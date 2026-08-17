/*
 * Le registre d'autorisations, c'est-à-dire ce qui empêche le service worker
 * d'être un oracle à secrets.
 *
 * Depuis que le secret est **réclamé** par le cadre au lieu de lui être envoyé, le
 * service worker répond à des demandes venues d'une page. Chacun des tests
 * ci-dessous est une façon de demander ce qu'on n'a pas le droit de demander, et
 * chacun doit se faire refuser. Un test qui passerait ici par accident — parce que
 * l'entrée n'existe pas, par exemple — ne prouverait rien : le premier bloc
 * établit donc d'abord qu'une réclamation **légitime** passe.
 */

import { strict as assert } from "node:assert";
import { describe, it } from "node:test";

import { MOTIFS, VIE_AUTORISATION, creerRegistre } from "../src/arriere-plan/autorisations.js";
import { GENRES } from "../src/commun/protocole.js";

const ONGLET = 7;
const ORIGINE = "https://demo.sidvault.invalid";
const ENTREE = "11111111111111111111111111111111";

/** Registre à horloge et tirage maîtrisés : l'expiration se teste sans attendre. */
function registreDEssai() {
  let instant = 1_000_000;
  let compteur = 0;
  const registre = creerRegistre({
    horloge: () => instant,
    tirage: () => {
      compteur += 1;
      return String(compteur).padStart(32, "0");
    },
  });
  return {
    registre,
    avancer(millisecondes) {
      instant += millisecondes;
    },
  };
}

function autorisationOrdinaire(registre) {
  return registre.ouvrir({
    tabId: ONGLET,
    id: ENTREE,
    genre: GENRES.identifiant,
    origine: ORIGINE,
  });
}

/** Réclamation conforme, dont chaque test ne change qu'un détail. */
function reclamation(jeton, surcharges = {}) {
  return {
    jeton,
    tabId: ONGLET,
    origine: ORIGINE,
    id: ENTREE,
    genre: GENRES.identifiant,
    ...surcharges,
  };
}

describe("registre d'autorisations — ce qui passe", () => {
  it("sert une réclamation conforme, et rend ce que l'autorisation couvrait", () => {
    const { registre } = registreDEssai();
    const jeton = autorisationOrdinaire(registre);
    const verdict = registre.servir(reclamation(jeton));
    assert.equal(verdict.ok, true);
    assert.equal(verdict.autorisation.id, ENTREE);
    assert.equal(verdict.autorisation.genre, GENRES.identifiant);
    assert.equal(verdict.autorisation.origine, ORIGINE);
    assert.equal(verdict.autorisation.tabId, ONGLET);
  });

  it("rend l'entrée et le genre **de l'autorisation**, jamais ceux du message", () => {
    // Le service worker se sert de ces valeurs pour composer sa demande à l'agent.
    // Elles doivent venir du registre, sans quoi la vérification qui précède
    // n'aurait servi à rien.
    const { registre } = registreDEssai();
    const jeton = registre.ouvrir({
      tabId: ONGLET,
      id: ENTREE,
      genre: GENRES.codeUnique,
      origine: ORIGINE,
    });
    const verdict = registre.servir(reclamation(jeton, { genre: GENRES.codeUnique }));
    assert.equal(verdict.ok, true);
    assert.equal(Object.isFrozen(verdict.autorisation), true);
    assert.equal(verdict.autorisation.genre, GENRES.codeUnique);
  });

  it("ne garde rien après révocation", () => {
    const { registre } = registreDEssai();
    const jeton = autorisationOrdinaire(registre);
    assert.equal(registre.taille(), 1);
    registre.revoquer(jeton);
    assert.equal(registre.taille(), 0);
    assert.equal(registre.servir(reclamation(jeton)).motif, MOTIFS.inconnue);
  });
});

describe("registre d'autorisations — ce qui est refusé", () => {
  it("refuse un jeton qui n'a jamais été émis", () => {
    const { registre } = registreDEssai();
    autorisationOrdinaire(registre);
    for (const jeton of ["", "x", "0".repeat(32), undefined, null, 7, {}]) {
      const verdict = registre.servir(reclamation(jeton));
      assert.equal(verdict.ok, false, String(jeton));
      assert.equal(verdict.motif, MOTIFS.inconnue, String(jeton));
    }
  });

  it("refuse la seconde réclamation : une autorisation ne sert qu'une fois", () => {
    const { registre } = registreDEssai();
    const jeton = autorisationOrdinaire(registre);
    assert.equal(registre.servir(reclamation(jeton)).ok, true);
    const seconde = registre.servir(reclamation(jeton));
    assert.equal(seconde.ok, false);
    assert.equal(seconde.motif, MOTIFS.dejaServie);
  });

  it("refuse une autorisation périmée, à la milliseconde", () => {
    const { registre, avancer } = registreDEssai();
    const jeton = autorisationOrdinaire(registre);
    avancer(VIE_AUTORISATION - 1);
    assert.equal(registre.servir(reclamation(jeton)).ok, true, "encore vivante juste avant");

    const autre = autorisationOrdinaire(registre);
    avancer(VIE_AUTORISATION);
    const verdict = registre.servir(reclamation(autre));
    assert.equal(verdict.ok, false);
    assert.equal(verdict.motif, MOTIFS.expiree);
  });

  it("refuse un autre onglet, et refuse un onglet absent", () => {
    const { registre } = registreDEssai();
    const jeton = autorisationOrdinaire(registre);
    for (const tabId of [ONGLET + 1, 0, undefined, null, "7"]) {
      const verdict = registre.servir(reclamation(jeton, { tabId }));
      assert.equal(verdict.ok, false, String(tabId));
      assert.equal(verdict.motif, MOTIFS.autreOnglet, String(tabId));
    }
  });

  it("refuse une origine différente — c'est le cadre tiers, revérifié ici", () => {
    const { registre } = registreDEssai();
    const jeton = autorisationOrdinaire(registre);
    for (const origine of [
      "https://malveillant.invalid",
      "https://demo.sidvault.invalid:8443",
      "http://demo.sidvault.invalid",
      "https://guichet.demo.sidvault.invalid",
      "",
      null,
      undefined,
    ]) {
      const verdict = registre.servir(reclamation(jeton, { origine }));
      assert.equal(verdict.ok, false, String(origine));
      assert.equal(verdict.motif, MOTIFS.autreOrigine, String(origine));
    }
  });

  it("refuse une autre entrée : un cadre ne parcourt pas le coffre", () => {
    // Le cas qui compte le plus. Sans ce contrôle, un cadre autorisé pour une
    // entrée demanderait les autres l'une après l'autre.
    const { registre } = registreDEssai();
    const jeton = autorisationOrdinaire(registre);
    for (const id of ["22222222222222222222222222222222", "", undefined, null]) {
      const verdict = registre.servir(reclamation(jeton, { id }));
      assert.equal(verdict.ok, false, String(id));
      assert.equal(verdict.motif, MOTIFS.autreEntree, String(id));
    }
  });

  it("refuse un autre genre : le cadre ne choisit pas ce qu'il reçoit", () => {
    const { registre } = registreDEssai();
    const jeton = autorisationOrdinaire(registre);
    const verdict = registre.servir(reclamation(jeton, { genre: GENRES.codeUnique }));
    assert.equal(verdict.ok, false);
    assert.equal(verdict.motif, MOTIFS.autreGenre);
  });

  it("refuse **avant** de rien décider d'autre, et l'ordre des contrôles le montre", () => {
    // Une réclamation fausse sur plusieurs points doit être refusée sur le
    // premier contrôle qui échoue, pas sur le dernier : chaque contrôle est une
    // fin de non-recevoir, aucun n'est une préférence.
    const { registre } = registreDEssai();
    const jeton = autorisationOrdinaire(registre);
    const verdict = registre.servir(
      reclamation(jeton, { tabId: 999, origine: "https://ailleurs.invalid", id: "0".repeat(32) }),
    );
    assert.equal(verdict.motif, MOTIFS.autreOnglet);
  });
});

describe("registre d'autorisations — hygiène", () => {
  it("n'ouvre qu'une autorisation par onglet : la précédente meurt", () => {
    const { registre } = registreDEssai();
    const premier = autorisationOrdinaire(registre);
    const second = autorisationOrdinaire(registre);
    assert.notEqual(premier, second);
    assert.equal(registre.taille(), 1);
    assert.equal(registre.servir(reclamation(premier)).motif, MOTIFS.inconnue);
    assert.equal(registre.servir(reclamation(second)).ok, true);
  });

  it("laisse vivre les autorisations d'autres onglets", () => {
    const { registre } = registreDEssai();
    const un = autorisationOrdinaire(registre);
    const deux = registre.ouvrir({
      tabId: ONGLET + 1,
      id: ENTREE,
      genre: GENRES.identifiant,
      origine: ORIGINE,
    });
    assert.equal(registre.taille(), 2);
    assert.equal(registre.servir(reclamation(un)).ok, true);
    assert.equal(registre.servir(reclamation(deux, { tabId: ONGLET + 1 })).ok, true);
  });

  it("balaie ce qui a expiré, pour que rien ne s'accumule", () => {
    const { registre, avancer } = registreDEssai();
    for (let onglet = 100; onglet < 110; onglet += 1) {
      registre.ouvrir({ tabId: onglet, id: ENTREE, genre: GENRES.identifiant, origine: ORIGINE });
    }
    assert.equal(registre.taille(), 10);
    avancer(VIE_AUTORISATION + 1);
    autorisationOrdinaire(registre);
    assert.equal(registre.taille(), 1, "le balayage ne laisse que la nouvelle");
  });

  it("ne note que des codes, et des miettes non secrètes", () => {
    const { registre } = registreDEssai();
    const jeton = autorisationOrdinaire(registre);
    registre.noterEchec(jeton, "ClientNotAllowed");
    registre.annoter(jeton, { secondes: 21 });
    assert.equal(registre.echec(jeton), "ClientNotAllowed");
    assert.deepEqual(registre.annotation(jeton), { secondes: 21 });
    registre.noterEchec(jeton, { texte: "objet" });
    assert.equal(registre.echec(jeton), null, "un échec qui n'est pas un code n'est pas gardé");
  });

  it("ne mémorise ni identifiant ni mot de passe : il n'a aucun champ pour", () => {
    // Ce qu'un registre garde, il peut le rendre. Celui-ci ne peut rendre qu'un
    // identifiant d'entrée, une origine, un onglet et un genre.
    const { registre } = registreDEssai();
    const jeton = autorisationOrdinaire(registre);
    const verdict = registre.servir(reclamation(jeton));
    assert.deepEqual(Object.keys(verdict.autorisation).sort(), ["genre", "id", "origine", "tabId"]);
  });

  it("tire des jetons distincts et imprévisibles avec le tirage réel", () => {
    const registre = creerRegistre();
    const jetons = new Set();
    for (let i = 0; i < 200; i += 1) {
      jetons.add(registre.ouvrir({ tabId: i, id: ENTREE, genre: GENRES.identifiant, origine: ORIGINE }));
    }
    assert.equal(jetons.size, 200);
    for (const jeton of jetons) assert.match(jeton, /^[0-9a-f]{32}$/);
  });
});
