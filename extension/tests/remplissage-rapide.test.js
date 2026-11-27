/*
 * L'icône dans le champ (docs/extension.md §10), et les trois sujets qu'elle
 * déclenche.
 *
 * Ce fichier existe pour un défaut précis, et le premier bloc en est la preuve :
 * le remplissage rapide déclarait à l'agent l'origine du **cadre** comme origine
 * de premier niveau. Dans une iframe d'origine tierce, `FillCredential` partait
 * donc avec `origin` et `top_origin` égales, et le refus `ThirdPartyFrame` que
 * docs/design.md §6.2 point 4 impose ne se déclenchait jamais — pas plus que la
 * garde du popup, qui n'était pas sur ce chemin. Les deux autres sujets
 * ouvraient la même porte plus discrètement : lister les entrées d'une origine,
 * et faire surgir la fenêtre native de mot de passe maître, depuis une iframe
 * que le propriétaire du coffre n'a pas visée.
 *
 * Les deux verrous sont vérifiés séparément, parce qu'ils ne protègent pas de la
 * même chose : celui du script de contenu évite d'émettre une demande qui serait
 * refusée, celui du service worker tient quand le premier est sauté. C'est le
 * second qui compte, et c'est le seul que ce fichier exerce en parlant
 * directement au service worker, sans passer par une page.
 */

import { strict as assert } from "node:assert";
import { describe, it } from "node:test";

import {
  ENTREES,
  MOT_DE_PASSE_DEMO,
  champsDeConnexion,
  creerFauxNavigateur,
} from "./faux-navigateur.js";
import { SUJETS_DE_CADRE, SUJETS_DE_REMPLISSAGE_RAPIDE } from "../src/commun/protocole.js";

const VICTIME = "https://demo.sidvault.invalid";
const ATTAQUANT = "https://malveillant.invalid";

async function prepare() {
  const navigateur = await creerFauxNavigateur();
  await navigateur.ouvrirLeCoffre();
  return navigateur;
}

/**
 * La disposition qui rend le défaut visible : une page de premier niveau tenue
 * par un tiers, et une iframe de l'origine du coffre.
 *
 * C'est le sens qui compte. L'iframe **est** la page de la victime, avec ses
 * champs et son origine ; ce que le tiers contrôle, c'est la page qui l'entoure
 * et le clic qu'il peut provoquer. Une entrée existe pour l'origine de l'iframe,
 * donc rien du côté de l'agent ne s'oppose au remplissage sinon la règle du
 * cadre tiers elle-même.
 */
function pageTierceAvecCadreVictime(navigateur) {
  navigateur.ajouterCadre({ tabId: 1, frameId: 0, origine: ATTAQUANT, champs: [] });
  return navigateur.ajouterCadre({
    tabId: 1,
    frameId: 7,
    origine: VICTIME,
    origineDuSommet: ATTAQUANT,
    champs: champsDeConnexion(),
  });
}

describe("remplissage rapide — le verrou du service worker", () => {
  it("refuse de remplir sur demande d'un cadre qui n'est pas le cadre principal", async () => {
    const navigateur = await prepare();
    const victime = pageTierceAvecCadreVictime(navigateur);

    const reponse = await navigateur.depuisLeCadre(victime, {
      sujet: SUJETS_DE_REMPLISSAGE_RAPIDE.remplir,
      id: ENTREES.avecTotp,
    });

    assert.equal(reponse.ok, false);
    // Et rien n'a été posé : le refus est en amont de toute autorisation, donc
    // aucun cadre n'a jamais eu de quoi réclamer.
    assert.deepEqual(navigateur.valeurs(victime), ["", ""]);
    assert.equal(navigateur.texteDesEnvois().includes(MOT_DE_PASSE_DEMO), false);
    assert.equal(
      navigateur.sujetsEnvoyes().includes(SUJETS_DE_CADRE.autoriser),
      false,
      "aucune autorisation n'est partie",
    );
  });

  it("ne liste aucune entrée pour un cadre qui n'est pas le cadre principal", async () => {
    // Ce que ce refus protège : `ListEntries` rendrait ici les titres et noms
    // d'utilisateur enregistrés pour l'origine de l'iframe, à une page que son
    // propriétaire n'a pas visée.
    const navigateur = await prepare();
    const victime = pageTierceAvecCadreVictime(navigateur);

    const reponse = await navigateur.depuisLeCadre(victime, {
      sujet: SUJETS_DE_REMPLISSAGE_RAPIDE.candidats,
    });

    assert.equal(reponse.ok, false);
    assert.equal(Object.hasOwn(reponse, "entrees"), false);
  });

  it("ne réveille pas la fenêtre de mot de passe maître pour un cadre imbriqué", async () => {
    // Le plus visible des trois : une iframe tierce ferait surgir la fenêtre
    // native de l'agent sur le bureau du propriétaire du coffre.
    const navigateur = await prepare();
    const victime = pageTierceAvecCadreVictime(navigateur);

    const reponse = await navigateur.depuisLeCadre(victime, {
      sujet: SUJETS_DE_REMPLISSAGE_RAPIDE.deverrouiller,
    });

    assert.equal(reponse.ok, false);
  });

  it("refuse même un sous-cadre de **même** origine que le sommet", async () => {
    /*
     * Le remplissage depuis le popup sert ce cas, et doit continuer de le servir
     * (`remplissage.test.js`). Le remplissage rapide, lui, n'a pas à le servir :
     * son origine de premier niveau est celle du cadre qui parle, et il n'existe
     * aucun moyen, depuis un cadre imbriqué, de savoir que le cadre principal
     * partage bien cette origine — `expediteur` ne le dit pas, et croire le
     * message serait croire la page. Refuser est donc la seule forme correcte, et
     * ce cadre garde de toute façon le chemin du popup.
     */
    const navigateur = await prepare();
    navigateur.ajouterCadre({ tabId: 1, frameId: 0, origine: VICTIME, champs: [] });
    const sous = navigateur.ajouterCadre({
      tabId: 1,
      frameId: 12,
      origine: VICTIME,
      origineDuSommet: VICTIME,
      champs: champsDeConnexion(),
    });

    const reponse = await navigateur.depuisLeCadre(sous, {
      sujet: SUJETS_DE_REMPLISSAGE_RAPIDE.remplir,
      id: ENTREES.avecTotp,
    });

    assert.equal(reponse.ok, false);
    assert.deepEqual(navigateur.valeurs(sous), ["", ""]);
  });

  it("sert le cadre principal — sans quoi les refus qui précèdent ne prouveraient rien", async () => {
    const navigateur = await prepare();
    const principal = navigateur.ajouterCadre({
      tabId: 1,
      frameId: 0,
      origine: VICTIME,
      champs: champsDeConnexion(),
    });

    const candidats = await navigateur.depuisLeCadre(principal, {
      sujet: SUJETS_DE_REMPLISSAGE_RAPIDE.candidats,
    });
    assert.equal(candidats.ok, true);
    assert.ok(candidats.entrees.length > 0);

    const reponse = await navigateur.depuisLeCadre(principal, {
      sujet: SUJETS_DE_REMPLISSAGE_RAPIDE.remplir,
      id: ENTREES.avecTotp,
    });
    assert.equal(reponse.ok, true);
    assert.deepEqual(navigateur.valeurs(principal), [
      "camille.dupont@exemple.fr",
      MOT_DE_PASSE_DEMO,
    ]);
    // Le secret n'a pas plus circulé par ce chemin que par celui du popup.
    assert.equal(navigateur.texteDesEnvois().includes(MOT_DE_PASSE_DEMO), false);
  });
});

describe("remplissage rapide — le verrou du script de contenu", () => {
  it("ne pose aucune icône dans un cadre d'origine tierce", async () => {
    const navigateur = await prepare();
    const victime = pageTierceAvecCadreVictime(navigateur);
    // L'icône naît dans un `setTimeout(…, 0)` : laisser passer les tours de
    // boucle est ce qui donne un sens à son absence.
    await navigateur.reposer();

    assert.deepEqual(navigateur.hotesDeRemplissageRapide(victime), []);
  });

  it("la pose dans un cadre principal qui porte un formulaire de connexion", async () => {
    const navigateur = await prepare();
    const principal = navigateur.ajouterCadre({
      tabId: 1,
      frameId: 0,
      origine: VICTIME,
      champs: champsDeConnexion(),
    });
    await navigateur.reposer();

    assert.equal(navigateur.hotesDeRemplissageRapide(principal).length, 1);
  });
});

describe("remplissage rapide : l'icône reste sur son champ", () => {
  /*
   * Le champ ancré est le mot de passe (indice 1) : 220 × 26 px en (20, 100)
   * par défaut, d'où une icône de 20 px, verticalement centrée à top = 103.
   */
  const MOT_DE_PASSE = 1;

  async function pageDeConnexion() {
    const navigateur = await prepare();
    const cadre = navigateur.ajouterCadre({
      tabId: 1,
      frameId: 0,
      origine: VICTIME,
      champs: champsDeConnexion(),
    });
    await navigateur.reposer();
    return { navigateur, cadre };
  }

  it("suit le champ quand il bouge sans défilement ni redimensionnement", async () => {
    const { navigateur, cadre } = await pageDeConnexion();
    assert.equal(navigateur.placementIcone(cadre).top, 103);

    navigateur.deplacerChamp(cadre, MOT_DE_PASSE, { top: 300, left: 50 });
    await navigateur.patienter(40);

    const placement = navigateur.placementIcone(cadre);
    assert.equal(placement.top, 303);
    assert.equal(placement.left, 50 + 220 - 6 - placement.taille);
  });

  it("s'aligne sur le retrait droit qu'un site réserve à son propre bouton", async () => {
    const { navigateur, cadre } = await pageDeConnexion();
    cadre.document.champs[MOT_DE_PASSE].styleCalcule = { paddingRight: "40px", borderRightWidth: "1px" };
    navigateur.deplacerChamp(cadre, MOT_DE_PASSE, { top: 110, left: 20 });
    await navigateur.patienter(40);

    const placement = navigateur.placementIcone(cadre);
    assert.equal(placement.left, 240 - 41 - placement.taille);
  });

  it("se range à gauche d'un bouton posé par-dessus le bord droit du champ", async () => {
    const { navigateur, cadre } = await pageDeConnexion();
    // Un œil « afficher le mot de passe » de 24 px, collé au bord droit.
    // Apparu sans que le champ bouge : c'est le contrôle périodique qui le voit.
    navigateur.poserCalque(cadre, { top: 101, left: 212, width: 24, height: 24 });
    await navigateur.patienter(300);

    const placement = navigateur.placementIcone(cadre);
    assert.ok(placement.left + placement.taille <= 212, `icône à ${placement.left}, sur le bouton`);
  });

  it("se cache quand un bandeau recouvre le champ entier, et revient après", async () => {
    const { navigateur, cadre } = await pageDeConnexion();
    const bandeau = navigateur.poserCalque(cadre, { top: 0, left: 0, width: 1000, height: 900 });
    await navigateur.patienter(300);
    assert.equal(navigateur.placementIcone(cadre).display, "none");

    cadre.document.calques.splice(cadre.document.calques.indexOf(bandeau), 1);
    await navigateur.patienter(300);
    assert.equal(navigateur.placementIcone(cadre).display, "block");
  });
});

describe("remplissage rapide : connexion en deux étapes", () => {
  const IDENTIFIANT_SEUL = [{ type: "email", nom: "identifier", autocomplete: "username" }];
  const MOT_DE_PASSE_SEUL = [{ type: "password", nom: "Passwd", autocomplete: "current-password" }];

  async function etapeUnePuisDeux(navigateur, { origineEtapeDeux = VICTIME } = {}) {
    const etapeUne = await navigateur.naviguer({ origine: VICTIME, champs: IDENTIFIANT_SEUL });
    const reponse = await navigateur.depuisLeCadre(etapeUne, {
      sujet: SUJETS_DE_REMPLISSAGE_RAPIDE.remplir,
      id: ENTREES.sansTotp,
    });
    assert.equal(reponse.ok, true);
    assert.equal(reponse.mode, "deux-etapes");
    return await navigateur.naviguer({ origine: origineEtapeDeux, champs: MOT_DE_PASSE_SEUL });
  }

  const candidats = (navigateur, cadre) =>
    navigateur.depuisLeCadre(cadre, { sujet: SUJETS_DE_REMPLISSAGE_RAPIDE.candidats });

  it("met en tête, à l'étape du mot de passe, le compte choisi à l'étape de l'identifiant", async () => {
    const navigateur = await prepare();
    const etapeDeux = await etapeUnePuisDeux(navigateur);

    const { entrees } = await candidats(navigateur, etapeDeux);
    assert.ok(entrees.length > 1, "il faut deux comptes pour que l'ordre prouve quelque chose");
    assert.equal(entrees[0].id, ENTREES.sansTotp);
    assert.equal(entrees[0].suite, true);
    assert.equal(entrees.filter((e) => e.suite === true).length, 1);
  });

  it("ne trie pas la liste d'une autre origine", async () => {
    const navigateur = await prepare();
    const ailleurs = "https://guichet.demo.sidvault.invalid";
    const etapeDeux = await etapeUnePuisDeux(navigateur, { origineEtapeDeux: ailleurs });

    const { entrees } = await candidats(navigateur, etapeDeux);
    assert.equal(entrees.some((e) => e.suite === true), false);
  });

  it("oublie le compte une fois l'étape du mot de passe remplie", async () => {
    const navigateur = await prepare();
    const etapeDeux = await etapeUnePuisDeux(navigateur);
    const reponse = await navigateur.depuisLeCadre(etapeDeux, {
      sujet: SUJETS_DE_REMPLISSAGE_RAPIDE.remplir,
      id: ENTREES.sansTotp,
    });
    assert.equal(reponse.ok, true);

    const { entrees } = await candidats(navigateur, etapeDeux);
    assert.equal(entrees.some((e) => e.suite === true), false);
  });

  it("déplace l'icône sur le mot de passe quand la page cache l'identifiant sans se recharger", async () => {
    const navigateur = await prepare();
    // Une seule page, comme Google : le mot de passe existe déjà mais reste caché.
    const cadre = navigateur.ajouterCadre({
      tabId: 1,
      frameId: 0,
      origine: VICTIME,
      champs: [...IDENTIFIANT_SEUL, ...MOT_DE_PASSE_SEUL],
    });
    const [identifiant, motDePasse] = cadre.document.champs;
    const cache = { width: 0, height: 0, top: 0, bottom: 0, left: 0, right: 0 };
    const montre = { width: 220, height: 26, top: 100, bottom: 126, left: 20, right: 240 };
    motDePasse.rect = { ...cache };
    await navigateur.reposer();
    assert.equal(navigateur.placementIcone(cadre).display, "block");

    // Passage à l'étape suivante : l'identifiant se cache, le mot de passe paraît.
    identifiant.rect = { ...cache };
    motDePasse.rect = { ...montre, top: 160, bottom: 186 };
    await navigateur.patienter(300);

    const placement = navigateur.placementIcone(cadre);
    assert.equal(navigateur.hotesDeRemplissageRapide(cadre).length, 1);
    assert.equal(placement.display, "block");
    assert.equal(placement.top, 160 + (26 - placement.taille) / 2);
  });
});

describe("remplissage rapide — la cause est nommée", () => {
  /*
   * Ce bloc existe à cause d'un dépannage réel : la bulle affichait « Agent
   * SidVault injoignable » alors que l'agent répondait parfaitement au popup,
   * parce qu'une seule phrase couvrait trois causes distinctes. Un verdict
   * vague se paie en temps perdu — c'est déjà l'argument de
   * `crates/sidvault-ui/src/diagnostic.rs`.
   */
  it("dit pourquoi elle ne liste rien, quand l'origine n'est pas remplissable", async () => {
    const navigateur = await prepare();
    const enClair = navigateur.ajouterCadre({
      tabId: 2,
      frameId: 0,
      origine: "http://demo.sidvault.invalid",
      champs: champsDeConnexion(),
    });

    const reponse = await navigateur.depuisLeCadre(enClair, {
      sujet: SUJETS_DE_REMPLISSAGE_RAPIDE.candidats,
    });

    // Pas une panne : un état que la bulle doit savoir afficher.
    assert.equal(reponse.ok, true);
    assert.equal(reponse.etat, null);
    assert.deepEqual(reponse.entrees, []);
    // Et surtout : un texte, sans quoi la bulle retomberait sur une phrase
    // générique qui accuserait l'agent à tort.
    assert.equal(typeof reponse.texte, "string");
    assert.ok(reponse.texte.length > 0, "un état sans entrées doit porter sa cause");
    assert.equal(
      reponse.texte.toLowerCase().includes("injoignable"),
      false,
      "l'agent n'est pas en cause ici, et le texte ne doit pas le laisser croire",
    );
  });
});

describe("remplissage rapide — la marque", () => {
  it("pose le logo SidVault, en donnée intégrée plutôt qu'en ressource exposée", async () => {
    /*
     * L'invariant vérifié ici n'est pas cosmétique : `manifeste.test.js`
     * interdit `web_accessible_resources`, donc le logo ne peut pas venir d'une
     * URL `chrome-extension://` — il ne serait pas chargeable, et le déclarer
     * accessible rendrait l'extension détectable par n'importe quelle page.
     * Une `data:` URI est la seule forme compatible avec cette promesse.
     */
    const navigateur = await prepare();
    const principal = navigateur.ajouterCadre({
      tabId: 1,
      frameId: 0,
      origine: VICTIME,
      champs: champsDeConnexion(),
    });
    await navigateur.reposer();

    const marque = navigateur.marqueDeRemplissageRapide(principal);
    assert.notEqual(marque, null, "l'icône doit exister avant qu'on parle de sa marque");
    assert.notEqual(marque.image, null, "le logo est une image, pas le cadenas de repli");
    assert.ok(
      marque.source.startsWith("data:image/png;base64,"),
      "le logo doit être intégré, pas chargé depuis une URL",
    );
    assert.equal(
      marque.source.includes("chrome-extension://"),
      false,
      "aucune ressource de l'extension n'est exposée aux pages",
    );
    // Décorative : le bouton porte déjà son `aria-label`, et une image nommée
    // ferait annoncer deux fois la même chose.
    assert.equal(marque.image.alt, "");
  });
});
