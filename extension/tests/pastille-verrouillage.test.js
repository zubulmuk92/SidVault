/*
 * La pastille « coffre déverrouillé », et le mensonge qu'elle pouvait dire.
 *
 * Elle n'était posée que sur réception d'un `StateChanged`. Or le texte de badge
 * vit dans le navigateur et **survit** à l'arrêt du service worker, que
 * Manifest V3 provoque à la moindre inactivité, tandis que l'abonnement qui
 * l'entretenait meurt avec le module. Si l'agent verrouille pendant cet arrêt,
 * le « ● » reste donc affiché : la pastille annonce un coffre ouvert qui est
 * fermé — le mauvais sens de l'erreur pour un indicateur dont la raison d'être
 * est de montrer que SidVault tient encore quelque chose.
 *
 * Ce que ce fichier vérifie : la pastille est effacée au démarrage du module,
 * avant tout événement, et reposée depuis le `Status` que le service worker
 * demande déjà. Et, tout aussi important, qu'elle ne coûte **rien** de plus :
 * aucun écouteur d'onglet, aucun sondage.
 */

import { strict as assert } from "node:assert";
import { describe, it } from "node:test";

import { champsDeConnexion, creerFauxNavigateur } from "./faux-navigateur.js";
import { SUJETS_DE_REMPLISSAGE_RAPIDE } from "../src/commun/protocole.js";

const ORIGINE = "https://demo.sidvault.invalid";
const URL_ONGLET = "https://demo.sidvault.invalid/connexion";

describe("pastille de verrouillage", () => {
  it("efface au démarrage du module la pastille qu'un service worker mort a laissée", async () => {
    // Le navigateur affiche encore le « ● » du service worker précédent ; celui
    // qui démarre n'en sait rien, et ne doit surtout pas le laisser tel quel.
    const navigateur = await creerFauxNavigateur({ pastilleInitiale: "●" });
    assert.equal(navigateur.pastilleGlobale(), "");
  });

  it("la repose depuis le `Status` que la fenêtre demande de toute façon", async () => {
    const navigateur = await creerFauxNavigateur();
    await navigateur.ouvrirLeCoffre();

    // Le désaccord que Manifest V3 rend possible : la pastille et l'état du
    // coffre ne se sont pas parlé, l'événement étant passé pendant un arrêt.
    navigateur.oublierLesPastilles();
    assert.equal(navigateur.pastilleGlobale(), "");

    await navigateur.fenetre({ sujet: "etat", tabId: 1, url: URL_ONGLET });
    assert.equal(navigateur.pastilleGlobale(), "●");
  });

  it("la repose aussi depuis le `Status` de la bulle de remplissage rapide", async () => {
    const navigateur = await creerFauxNavigateur();
    await navigateur.ouvrirLeCoffre();
    const principal = navigateur.ajouterCadre({
      tabId: 1,
      frameId: 0,
      origine: ORIGINE,
      champs: champsDeConnexion(),
    });

    navigateur.oublierLesPastilles();
    await navigateur.depuisLeCadre(principal, { sujet: SUJETS_DE_REMPLISSAGE_RAPIDE.candidats });
    assert.equal(navigateur.pastilleGlobale(), "●");
  });

  it("ne pose aucun écouteur d'onglet pour elle", async () => {
    /*
     * La règle dure de `service.js` : les deux écouteurs de `chrome.tabs` ne
     * sont posés que pendant qu'une proposition d'enregistrement attend, parce
     * qu'un écouteur permanent réveillerait le service worker à chaque
     * chargement de page de chaque onglet — et parce que Manifest V3 le
     * ressusciterait pour un état qu'il a justement perdu. Une pastille n'est
     * pas une raison d'y déroger, et un sondage périodique en serait une pire.
     */
    const navigateur = await creerFauxNavigateur({ pastilleInitiale: "●" });
    await navigateur.ouvrirLeCoffre();
    await navigateur.fenetre({ sujet: "etat", tabId: 1, url: URL_ONGLET });

    assert.equal(navigateur.ecouteursDOnglet(), 0);
  });
});
