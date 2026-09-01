/*
 * La bulle « Mot de passe fort suggéré », jouée dans le faux navigateur.
 *
 * Deux défauts sont exercés ici, et tous deux ne se voient que sur un
 * formulaire de **changement** de mot de passe — actuel, nouveau, confirmer.
 * `MODES.nouveauMotDePasse` couvre l'inscription et le changement, et c'est ce
 * qui les avait masqués : sur une inscription, le champ à remplir depuis le
 * coffre et le champ à tirer au sort sont le même, donc tout marchait.
 *
 *  1. **la bulle visait le mauvais champ.** Elle s'ouvrait au focus de
 *     `cibles.motDePasse`, qui désigne le mot de passe **actuel** sur un
 *     changement (`modele-champs.js`, `repartirMotsDePasse`) : elle paraissait
 *     donc en focalisant « Mot de passe actuel » et jamais « Nouveau mot de
 *     passe », et « Utiliser » écrivait l'aléa dans « actuel » et « confirmer »
 *     en laissant « nouveau » vide ;
 *  2. **le mot de passe généré n'était jamais proposé à l'enregistrement.** La
 *     proposition naît de `dernierRemplissage.intact === false`, et `intact` ne
 *     bascule que par l'écouteur `input`, qui sort tôt pendant une pose. Après
 *     un remplissage depuis le coffre suivi d'un « Utiliser », la soumission
 *     concluait donc « rien à proposer », et le mot de passe tiré disparaissait
 *     sans le moindre signal.
 */

import { strict as assert } from "node:assert";
import { describe, it } from "node:test";

import {
  ENTREES,
  MOT_DE_PASSE_DEMO,
  champsDeChangementDeMotDePasse,
  creerFauxNavigateur,
} from "./faux-navigateur.js";

const ORIGINE = "https://demo.sidvault.invalid";
const URL_ONGLET = "https://demo.sidvault.invalid/mot-de-passe";

/** Un onglet ouvert sur un formulaire de changement de mot de passe. */
async function prepare() {
  const navigateur = await creerFauxNavigateur();
  await navigateur.ouvrirLeCoffre();
  const cadre = navigateur.ajouterCadre({
    tabId: 1,
    frameId: 0,
    origine: ORIGINE,
    champs: champsDeChangementDeMotDePasse(),
  });
  return { navigateur, cadre };
}

const ACTUEL = 0;
const NOUVEAU = 1;
const CONFIRMER = 2;

describe("suggestion de mot de passe — quel champ elle vise", () => {
  it("ne paraît pas au focus du mot de passe actuel", async () => {
    const { navigateur, cadre } = await prepare();
    await navigateur.focaliser(cadre, ACTUEL);
    assert.equal(navigateur.suggestion(cadre), null);
  });

  it("paraît au focus du nouveau mot de passe", async () => {
    const { navigateur, cadre } = await prepare();
    await navigateur.focaliser(cadre, NOUVEAU);
    const bulle = navigateur.suggestion(cadre);
    assert.notEqual(bulle, null, "aucune bulle n'a été affichée");
    assert.match(bulle.texte, /Mot de passe fort suggéré/);
  });

  it("écrit dans le nouveau mot de passe et sa confirmation, jamais dans l'actuel", async () => {
    const { navigateur, cadre } = await prepare();
    await navigateur.focaliser(cadre, NOUVEAU);
    const bulle = navigateur.suggestion(cadre);
    await bulle.bouton("Utiliser").declencher("click");

    const [actuel, nouveau, confirmer] = navigateur.valeurs(cadre);
    assert.equal(actuel, "", "l'aléa a été écrit dans le mot de passe actuel");
    assert.ok(nouveau.length >= 20, "le nouveau mot de passe est resté vide");
    assert.equal(confirmer, nouveau);

    // La bulle se referme après usage, et ce qu'elle a tiré n'y reste pas
    // affiché sur la page.
    assert.equal(navigateur.suggestion(cadre), null);
  });
});

describe("suggestion de mot de passe — ce qui suit la soumission", () => {
  it("propose d'enregistrer un mot de passe généré après un remplissage depuis le coffre", async () => {
    /*
     * L'enchaînement exact du défaut : le coffre remplit le formulaire — ce qui
     * pose la trace « ce formulaire vient du coffre » —, puis le propriétaire
     * tire un mot de passe neuf et l'utilise. La pose de ce mot de passe se fait
     * sous `poseEnCours`, donc l'écouteur `input` ne voit rien passer : sans
     * effacement explicite de la trace, la soumission conclut qu'il n'y a rien à
     * proposer, et le mot de passe tiré est perdu.
     */
    const { navigateur, cadre } = await prepare();

    const remplissage = await navigateur.fenetre({
      sujet: "remplir",
      tabId: 1,
      url: URL_ONGLET,
      id: ENTREES.avecTotp,
    });
    assert.equal(remplissage.ok, true);
    assert.equal(navigateur.valeurs(cadre)[ACTUEL], MOT_DE_PASSE_DEMO);

    await navigateur.focaliser(cadre, NOUVEAU);
    const bulle = navigateur.suggestion(cadre);
    assert.notEqual(bulle, null);
    await bulle.bouton("Utiliser").declencher("click");
    assert.notEqual(navigateur.valeurs(cadre)[NOUVEAU], "");

    await navigateur.soumettre(cadre);

    // L'invite paraît : le service worker a retenu quelque chose à proposer.
    const invite = await navigateur.attendreLInvite(cadre);
    assert.match(invite.texte, /Enregistrer dans SidVault/);
    assert.match(invite.texte, new RegExp(ORIGINE.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
    assert.equal(navigateur.pastille(1), "1");
  });

  it("ne propose toujours rien après un remplissage que personne n'a touché", async () => {
    // Le comportement que l'effacement ne doit pas emporter avec lui : ce qui
    // sort du coffre et que personne ne modifie n'a pas à y être réenregistré.
    const { navigateur, cadre } = await prepare();

    const remplissage = await navigateur.fenetre({
      sujet: "remplir",
      tabId: 1,
      url: URL_ONGLET,
      id: ENTREES.avecTotp,
    });
    assert.equal(remplissage.ok, true);

    await navigateur.soumettre(cadre);
    await navigateur.reposer();

    assert.equal(navigateur.invite(cadre), null, "une invite a paru sur un remplissage intact");
    assert.equal(navigateur.pastille(1), "");
  });
});
