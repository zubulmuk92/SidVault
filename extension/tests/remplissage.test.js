/*
 * Le remplissage, joué en entier : fenêtre → service worker → cadres → agent.
 *
 * Ce fichier exerce les **vrais** fichiers, dans un faux navigateur qui imite le
 * routage de messages de Chrome (`faux-navigateur.js`). Ce qu'il cherche à établir
 * tient en une phrase : **un secret ne part jamais vers un cadre, il ne peut que
 * lui être rendu en réponse à une demande que le service worker a autorisée.**
 *
 * La propriété est vérifiée de deux côtés à la fois, et il faut les deux :
 *
 *  - par le contenu de ce qui passe : le journal de tout ce que
 *    `chrome.tabs.sendMessage` a reçu est fouillé, à chaque test, à la recherche
 *    du mot de passe de démonstration ;
 *  - par le comportement : un cadre qui réclame sans autorisation, deux fois, pour
 *    une autre entrée, ou depuis une autre origine, n'obtient rien.
 *
 * Le cas du sous-cadre de même origine a son test à lui. C'est celui que
 * l'ancienne diffusion servait, et le perdre serait une régression : un
 * formulaire logé dans une iframe de même origine doit toujours se remplir.
 */

import { strict as assert } from "node:assert";
import { describe, it } from "node:test";

import {
  ENTREES,
  MOT_DE_PASSE_DEMO,
  champsAvecCodeUnique,
  champsDeConnexion,
  creerFauxNavigateur,
} from "./faux-navigateur.js";
import { ECHECS, GENRES, SUJETS_DE_CADRE, SUJET_RECLAMATION, texteEchec } from "../src/commun/protocole.js";

const ORIGINE = "https://demo.sidvault.invalid";
const URL_ONGLET = "https://demo.sidvault.invalid/connexion";
const TIERS = "https://malveillant.invalid";

/** Un navigateur avec un coffre de démonstration ouvert. */
async function prepare() {
  const navigateur = await creerFauxNavigateur();
  await navigateur.ouvrirLeCoffre();
  return navigateur;
}

/** Demande un remplissage comme la fenêtre le fait, sur l'onglet 1. */
function remplir(navigateur, id = ENTREES.avecTotp) {
  return navigateur.fenetre({ sujet: "remplir", tabId: 1, url: URL_ONGLET, id });
}

/**
 * Le contrôle qui doit valoir dans **tous** les tests de ce fichier.
 *
 * Rien de ce qui a été passé à `chrome.tabs.sendMessage` ne porte le mot de passe,
 * et aucun sujet autre que les trois sujets sans secret n'y est passé.
 */
function riensSecretVersLesCadres(navigateur) {
  const texte = navigateur.texteDesEnvois();
  assert.equal(texte.includes(MOT_DE_PASSE_DEMO), false, "un mot de passe est parti vers un cadre");
  assert.equal(texte.includes("motDePasse"), false, "un champ de mot de passe est parti vers un cadre");
  assert.equal(texte.includes("charge"), false, "une charge utile est partie vers un cadre");
  for (const sujet of navigateur.sujetsEnvoyes()) {
    assert.ok(
      Object.values(SUJETS_DE_CADRE).includes(sujet),
      `sujet inattendu envoyé à un cadre : ${sujet}`,
    );
  }
}

describe("remplissage — le cas ordinaire", () => {
  it("remplit le cadre principal, et le secret ne passe que par la réponse", async () => {
    const navigateur = await prepare();
    const principal = navigateur.ajouterCadre({ tabId: 1, frameId: 0, champs: champsDeConnexion() });

    const reponse = await remplir(navigateur);

    assert.equal(reponse.ok, true);
    assert.equal(reponse.mode, "connexion");
    // Champ par champ : ces objets viennent du contexte du cadre, et une
    // comparaison profonde stricte porterait aussi sur leur prototype.
    assert.equal(reponse.rempli.identifiant, true);
    assert.equal(reponse.rempli.motDePasse, true);
    assert.equal(reponse.rempli.confirmation, false);
    assert.deepEqual(navigateur.valeurs(principal), [
      "camille.dupont@exemple.fr",
      MOT_DE_PASSE_DEMO,
    ]);

    riensSecretVersLesCadres(navigateur);
  });

  it("ne diffuse rien quand le cadre principal a répondu", async () => {
    const navigateur = await prepare();
    navigateur.ajouterCadre({ tabId: 1, frameId: 0, champs: champsDeConnexion() });
    await remplir(navigateur);

    const autorisations = navigateur.versLesCadres.filter(
      (e) => e.message.sujet === SUJETS_DE_CADRE.autoriser,
    );
    assert.equal(autorisations.length, 1);
    assert.deepEqual(autorisations[0].options, { frameId: 0 });
  });

  it("réclame l'entrée sur laquelle l'utilisateur a cliqué, et une seule fois", async () => {
    const navigateur = await prepare();
    navigateur.ajouterCadre({ tabId: 1, frameId: 0, champs: champsDeConnexion() });
    await remplir(navigateur, ENTREES.sansTotp);

    const reclamations = navigateur.versLeWorker.filter((m) => m.message.sujet === SUJET_RECLAMATION);
    assert.equal(reclamations.length, 1);
    assert.equal(reclamations[0].message.id, ENTREES.sansTotp);
    assert.equal(reclamations[0].message.genre, GENRES.identifiant);
  });

  it("n'interroge pas le coffre quand la page n'a aucun champ", async () => {
    const navigateur = await prepare();
    navigateur.ajouterCadre({ tabId: 1, frameId: 0, champs: [] });

    const reponse = await remplir(navigateur);
    assert.equal(reponse.ok, false);
    assert.equal(reponse.texte, texteEchec(ECHECS.aucunChamp));

    const reclamations = navigateur.versLeWorker.filter((m) => m.message.sujet === SUJET_RECLAMATION);
    assert.equal(reclamations.length, 0, "un cadre sans champ ne réclame rien");
    riensSecretVersLesCadres(navigateur);
  });
});

describe("remplissage — le sous-cadre de même origine", () => {
  it("remplit un sous-cadre de même origine quand le cadre principal n'a pas de champ", async () => {
    // Le cas que l'ancienne diffusion servait. Il doit continuer de fonctionner :
    // c'est un formulaire dans une iframe du même site, et il n'y a aucune raison
    // de le refuser.
    const navigateur = await prepare();
    const principal = navigateur.ajouterCadre({ tabId: 1, frameId: 0, champs: [] });
    const sous = navigateur.ajouterCadre({ tabId: 1, frameId: 12, champs: champsDeConnexion() });

    const reponse = await remplir(navigateur);

    assert.equal(reponse.ok, true);
    assert.deepEqual(navigateur.valeurs(sous), ["camille.dupont@exemple.fr", MOT_DE_PASSE_DEMO]);
    assert.deepEqual(navigateur.valeurs(principal), []);
    riensSecretVersLesCadres(navigateur);
  });

  it("diffuse alors une autorisation sans secret, et le secret ne suit pas ce chemin", async () => {
    const navigateur = await prepare();
    navigateur.ajouterCadre({ tabId: 1, frameId: 0, champs: [] });
    navigateur.ajouterCadre({ tabId: 1, frameId: 12, champs: champsDeConnexion() });
    await remplir(navigateur);

    const diffusions = navigateur.versLesCadres.filter(
      (e) => e.options === null && e.message.sujet === SUJETS_DE_CADRE.autoriser,
    );
    assert.ok(diffusions.length >= 1, "la diffusion a bien eu lieu");
    for (const diffusion of diffusions) {
      // Ce qui est diffusé : un sujet, une origine, un genre, un identifiant
      // d'entrée, un jeton. Rien d'autre n'a de champ où se mettre.
      assert.deepEqual(Object.keys(diffusion.message).sort(), [
        "genre",
        "idEntree",
        "jeton",
        "origineAttendue",
        "sujet",
      ]);
      assert.equal(diffusion.message.sujet, SUJETS_DE_CADRE.autoriser);
    }
    riensSecretVersLesCadres(navigateur);
  });

  it("sert le secret au sous-cadre, pas au cadre principal", async () => {
    const navigateur = await prepare();
    navigateur.ajouterCadre({ tabId: 1, frameId: 0, champs: [] });
    navigateur.ajouterCadre({ tabId: 1, frameId: 12, champs: champsDeConnexion() });
    await remplir(navigateur);

    const reclamations = navigateur.versLeWorker.filter((m) => m.message.sujet === SUJET_RECLAMATION);
    assert.equal(reclamations.length, 1);
    assert.equal(reclamations[0].expediteur.frameId, 12);
  });
});

describe("remplissage — le cadre d'origine tierce", () => {
  it("ne remplit rien, ne réclame rien, et nomme l'origine qui réclamait", async () => {
    const navigateur = await prepare();
    navigateur.ajouterCadre({ tabId: 1, frameId: 0, champs: [] });
    const tiers = navigateur.ajouterCadre({
      tabId: 1,
      frameId: 3,
      origine: TIERS,
      origineDuSommet: ORIGINE,
      champs: champsDeConnexion(),
    });

    const reponse = await remplir(navigateur);

    assert.equal(reponse.ok, false);
    assert.match(reponse.texte, /cadre d'origine tierce/);
    assert.match(reponse.texte, new RegExp(TIERS.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
    assert.deepEqual(navigateur.valeurs(tiers), ["", ""], "rien n'a été posé dans le cadre tiers");

    const reclamations = navigateur.versLeWorker.filter((m) => m.message.sujet === SUJET_RECLAMATION);
    assert.equal(reclamations.length, 0, "le cadre tiers n'a rien réclamé");
    riensSecretVersLesCadres(navigateur);
  });

  it("refuse la réclamation d'un cadre tiers qui présente le vrai jeton", async () => {
    // Le cadre tiers a reçu l'autorisation par la diffusion : elle ne porte pas de
    // secret, mais elle porte un jeton. Un cadre qui saute sa propre garde
    // d'origine et réclame quand même doit se faire refuser par le service worker,
    // qui compare son origine à celle que **le navigateur** lui attribue.
    const navigateur = await prepare();
    navigateur.ajouterCadre({ tabId: 1, frameId: 0, muet: true });
    const tiers = navigateur.ajouterCadre({
      tabId: 1,
      frameId: 3,
      origine: TIERS,
      origineDuSommet: ORIGINE,
      script: false,
    });

    // Ne pas attendre : le cadre muet garde l'autorisation vivante.
    void remplir(navigateur);
    const envoi = await navigateur.attendreEnvoi(SUJETS_DE_CADRE.autoriser);
    const jeton = envoi.message.jeton;
    assert.match(jeton, /^[0-9a-f]{32}$/);

    const reponse = await navigateur.depuisLeCadre(tiers, {
      sujet: SUJET_RECLAMATION,
      jeton,
      id: ENTREES.avecTotp,
      genre: GENRES.identifiant,
    });

    assert.equal(reponse.ok, false);
    assert.equal(Object.hasOwn(reponse, "motDePasse"), false);
    assert.deepEqual(Object.keys(reponse), ["ok"], "le refus est nu : aucun motif à cartographier");
  });
});

describe("remplissage — le service worker n'est pas un oracle", () => {
  /**
   * Ouvre une autorisation et la garde vivante, pour la mettre à l'épreuve.
   *
   * Le cadre `muet` accepte le message et ne répond jamais : le service worker
   * attend donc toujours son compte rendu, et l'autorisation n'est pas encore
   * révoquée. C'est exactement l'instant où un cadre malveillant tenterait sa
   * chance.
   */
  async function autorisationVivante(navigateur, { genre = GENRES.identifiant } = {}) {
    navigateur.ajouterCadre({ tabId: 1, frameId: 0, muet: true });
    const legitime = navigateur.ajouterCadre({ tabId: 1, frameId: 5, script: false });
    if (genre === GENRES.codeUnique) {
      void navigateur.fenetre({ sujet: "codeTotp", tabId: 1, url: URL_ONGLET, id: ENTREES.avecTotp });
    } else {
      void remplir(navigateur);
    }
    const envoi = await navigateur.attendreEnvoi(SUJETS_DE_CADRE.autoriser);
    return { jeton: envoi.message.jeton, legitime };
  }

  /** Réclamation conforme, dont chaque test ne change qu'un détail. */
  function reclamation(jeton, surcharges = {}) {
    return {
      sujet: SUJET_RECLAMATION,
      jeton,
      id: ENTREES.avecTotp,
      genre: GENRES.identifiant,
      ...surcharges,
    };
  }

  function refuse(reponse, propos) {
    assert.equal(reponse?.ok, false, propos);
    assert.equal(JSON.stringify(reponse).includes(MOT_DE_PASSE_DEMO), false, propos);
    assert.deepEqual(Object.keys(reponse), ["ok"], propos);
  }

  it("sert la réclamation légitime — sans quoi les refus qui suivent ne prouveraient rien", async () => {
    const navigateur = await prepare();
    const { jeton, legitime } = await autorisationVivante(navigateur);
    const reponse = await navigateur.depuisLeCadre(legitime, reclamation(jeton));
    assert.equal(reponse.ok, true);
    assert.equal(reponse.motDePasse, MOT_DE_PASSE_DEMO);
    assert.equal(reponse.identifiant, "camille.dupont@exemple.fr");
    riensSecretVersLesCadres(navigateur);
  });

  it("refuse un jeton inventé", async () => {
    const navigateur = await prepare();
    const { legitime } = await autorisationVivante(navigateur);
    for (const jeton of ["", "0".repeat(32), "pas-un-jeton", undefined]) {
      refuse(await navigateur.depuisLeCadre(legitime, reclamation(jeton)), String(jeton));
    }
  });

  it("refuse la seconde réclamation, même du bon cadre avec le bon jeton", async () => {
    const navigateur = await prepare();
    const { jeton, legitime } = await autorisationVivante(navigateur);
    assert.equal((await navigateur.depuisLeCadre(legitime, reclamation(jeton))).ok, true);
    refuse(await navigateur.depuisLeCadre(legitime, reclamation(jeton)), "deuxième fois");
  });

  it("refuse une autre entrée que celle autorisée", async () => {
    const navigateur = await prepare();
    const { jeton, legitime } = await autorisationVivante(navigateur);
    for (const id of [ENTREES.sansTotp, ENTREES.sousDomaine, "0".repeat(32), undefined]) {
      refuse(await navigateur.depuisLeCadre(legitime, reclamation(jeton, { id })), String(id));
    }
  });

  it("refuse un autre genre que celui autorisé", async () => {
    const navigateur = await prepare();
    const { jeton, legitime } = await autorisationVivante(navigateur);
    refuse(await navigateur.depuisLeCadre(legitime, reclamation(jeton, { genre: GENRES.codeUnique })));
  });

  it("refuse un cadre d'un autre onglet", async () => {
    const navigateur = await prepare();
    const { jeton } = await autorisationVivante(navigateur);
    const ailleurs = navigateur.ajouterCadre({ tabId: 2, frameId: 0, script: false });
    refuse(await navigateur.depuisLeCadre(ailleurs, reclamation(jeton)));
  });

  it("refuse la fenêtre de l'extension elle-même : elle n'est pas un cadre de page", async () => {
    const navigateur = await prepare();
    const { jeton } = await autorisationVivante(navigateur);
    const reponse = await navigateur.fenetre(reclamation(jeton));
    assert.equal(reponse.ok, false);
    assert.equal(JSON.stringify(reponse).includes(MOT_DE_PASSE_DEMO), false);
  });

  it("refuse un jeton dont le remplissage est terminé : l'autorisation est révoquée", async () => {
    const navigateur = await prepare();
    navigateur.ajouterCadre({ tabId: 1, frameId: 0, champs: champsDeConnexion() });
    const reponse = await remplir(navigateur);
    assert.equal(reponse.ok, true);

    const jeton = navigateur.versLesCadres.find(
      (e) => e.message.sujet === SUJETS_DE_CADRE.autoriser,
    ).message.jeton;
    const rejoueur = navigateur.ajouterCadre({ tabId: 1, frameId: 9, script: false });
    refuse(await navigateur.depuisLeCadre(rejoueur, reclamation(jeton)));
  });

  it("refuse une réclamation qui ne suit aucune autorisation du tout", async () => {
    const navigateur = await prepare();
    const cadre = navigateur.ajouterCadre({ tabId: 1, frameId: 0, script: false });
    refuse(await navigateur.depuisLeCadre(cadre, reclamation("f".repeat(32))));
    const reclamations = navigateur.versLeWorker.filter((m) => m.message.sujet === SUJET_RECLAMATION);
    assert.equal(reclamations.length, 1, "la demande a bien été faite, et bien refusée");
  });
});

describe("code à usage unique — le même chemin, pour la même raison", () => {
  it("pose le code dans le champ prévu sans jamais le diffuser", async () => {
    const navigateur = await prepare();
    const cadre = navigateur.ajouterCadre({ tabId: 1, frameId: 0, champs: champsAvecCodeUnique() });

    const reponse = await navigateur.fenetre({
      sujet: "codeTotp",
      tabId: 1,
      url: URL_ONGLET,
      id: ENTREES.avecTotp,
    });

    assert.equal(reponse.ok, true);
    assert.equal(typeof reponse.secondes, "number");
    const code = navigateur.valeurs(cadre)[2];
    assert.match(code, /^[0-9]{6}$/);

    // Le code est un second facteur : il ne doit pas plus être diffusé qu'un mot
    // de passe (docs/design.md §6.2 point 6).
    assert.equal(navigateur.texteDesEnvois().includes(code), false);
    riensSecretVersLesCadres(navigateur);

    // Et ce succès n'est plus gratuit : le faux agent applique désormais à
    // `TotpCode` le même verdict d'origine qu'à `FillCredential`, donc ce code
    // n'a pu être servi que parce que le service worker a déclaré les deux
    // origines. Le test suivant en fait la démonstration en sens inverse.
  });

  it("n'autorise le code que pour l'entrée cliquée", async () => {
    const navigateur = await prepare();
    navigateur.ajouterCadre({ tabId: 1, frameId: 0, muet: true });
    const cadre = navigateur.ajouterCadre({ tabId: 1, frameId: 4, script: false });
    void navigateur.fenetre({
      sujet: "codeTotp",
      tabId: 1,
      url: URL_ONGLET,
      id: ENTREES.avecTotp,
    });
    const envoi = await navigateur.attendreEnvoi(SUJETS_DE_CADRE.autoriser);

    const autre = await navigateur.depuisLeCadre(cadre, {
      sujet: SUJET_RECLAMATION,
      jeton: envoi.message.jeton,
      id: ENTREES.sansTotp,
      genre: GENRES.codeUnique,
    });
    assert.equal(autre.ok, false);

    const bonne = await navigateur.depuisLeCadre(cadre, {
      sujet: SUJET_RECLAMATION,
      jeton: envoi.message.jeton,
      id: ENTREES.avecTotp,
      genre: GENRES.codeUnique,
    });
    assert.equal(bonne.ok, true);
    assert.match(bonne.code, /^[0-9]{6}$/);
  });

  /*
   * **Ce test est le discriminant du point 6 de docs/design.md §6.2.**
   *
   * L'agent — et donc le faux agent, qui l'imite à la lettre — vérifie
   * maintenant l'origine d'un `TotpCode` **avant** de regarder si l'entrée porte
   * un générateur. Les deux issues se distinguent donc, et c'est exactement ce
   * qui rend ce test capable de voir ce qu'aucun autre ne voit :
   *
   *  - origines acceptées, entrée sans générateur → `EntryNotFound` ;
   *  - origines absentes ou refusées → `ClientNotAllowed`.
   *
   * Un service worker qui aurait oublié de déclarer les deux origines — comme il
   * le faisait avant ce jalon, `TotpCode` ne portant qu'un identifiant d'entrée —
   * obtiendrait donc ici le second texte. C'est la preuve, par le comportement et
   * non par la lecture du code, que la demande part avec ses origines.
   */
  it("déclare les deux origines : une entrée sans générateur répond « introuvable », pas « refusé »", async () => {
    const navigateur = await prepare();
    navigateur.ajouterCadre({ tabId: 1, frameId: 0, champs: champsAvecCodeUnique() });

    // `sansTotp` est enregistrée sur l'origine de l'onglet, et ne porte aucun
    // générateur : l'origine passe, le générateur manque.
    const reponse = await navigateur.fenetre({
      sujet: "codeTotp",
      tabId: 1,
      url: URL_ONGLET,
      id: ENTREES.sansTotp,
    });

    assert.equal(reponse.ok, false);
    assert.equal(reponse.texte, texteEchec("EntryNotFound"));
    assert.notEqual(
      reponse.texte,
      texteEchec("ClientNotAllowed"),
      "un refus d'origine ici voudrait dire que les origines ne sont pas parties",
    );
    riensSecretVersLesCadres(navigateur);
  });

  /*
   * Le pendant : une entrée qui porte bien un générateur mais dont l'origine
   * enregistrée n'est pas celle de l'onglet. Le code est refusé, et il l'est par
   * **l'agent**, sur la même règle que le mot de passe — pas par la garde de
   * l'extension, qui n'aurait rien à reprocher à une entrée de la liste.
   */
  it("ne rend aucun code pour une entrée dont l'origine ne correspond pas", async () => {
    const navigateur = await prepare();
    navigateur.ajouterCadre({ tabId: 1, frameId: 0, champs: champsAvecCodeUnique() });

    const reponse = await navigateur.fenetre({
      sujet: "codeTotp",
      tabId: 1,
      url: URL_ONGLET,
      id: ENTREES.sousDomaine,
    });

    assert.equal(reponse.ok, false);
    assert.equal(reponse.texte, texteEchec("ClientNotAllowed"));
    riensSecretVersLesCadres(navigateur);
  });
});

describe("code à usage unique affiché dans la fenêtre", () => {
  const lire = (navigateur, id, url = URL_ONGLET) =>
    navigateur.fenetre({ sujet: "lireCodeTotp", tabId: 1, url, id });

  it("rend le code et son délai à la fenêtre, sans rien envoyer aux cadres", async () => {
    const navigateur = await prepare();
    navigateur.ajouterCadre({ tabId: 1, frameId: 0, champs: champsDeConnexion() });
    const envoisAvant = navigateur.sujetsEnvoyes().length;

    const reponse = await lire(navigateur, ENTREES.avecTotp);
    assert.equal(reponse.ok, true);
    assert.match(reponse.code, /^[0-9]{6}$/);
    assert.equal(typeof reponse.secondes, "number");
    assert.deepEqual(Object.keys(reponse).sort(), ["code", "ok", "secondes"]);
    // Le code va à la fenêtre et nulle part ailleurs : aucun cadre n'est sollicité.
    assert.equal(navigateur.sujetsEnvoyes().length, envoisAvant);
    assert.equal(navigateur.texteDesEnvois().includes(reponse.code), false);
  });

  it("refuse l'entrée d'un autre site que celui de l'onglet", async () => {
    const navigateur = await prepare();
    const reponse = await lire(navigateur, ENTREES.avecTotp, "https://malveillant.invalid/connexion");
    assert.equal(reponse.ok, false);
    assert.equal("code" in reponse, false);
  });

  it("refuse ce sujet à une page", async () => {
    const navigateur = await prepare();
    const cadre = navigateur.ajouterCadre({ tabId: 1, frameId: 0, champs: champsDeConnexion() });
    const reponse = await navigateur.depuisLeCadre(cadre, {
      sujet: "lireCodeTotp",
      tabId: 1,
      url: URL_ONGLET,
      id: ENTREES.avecTotp,
    });
    assert.equal(reponse.ok, false);
    assert.equal("code" in reponse, false);
  });
});

describe("remplissage — ce que la fenêtre apprend", () => {
  it("apprend ce qui a été rempli, jamais ce qui a été écrit", async () => {
    const navigateur = await prepare();
    navigateur.ajouterCadre({ tabId: 1, frameId: 0, champs: champsDeConnexion() });
    const reponse = await remplir(navigateur);
    assert.equal(JSON.stringify(reponse).includes(MOT_DE_PASSE_DEMO), false);
    assert.deepEqual(Object.keys(reponse).sort(), ["aCodeUnique", "mode", "ok", "rempli"]);
  });

  it("rapporte le refus de l'agent avec ses mots, sans que la page ait à le répéter", async () => {
    // L'entrée `33333…` est enregistrée sur un sous-domaine : le faux agent la
    // refuse pour cette origine, exactement comme le vrai. Le cadre, lui, ne
    // rapporte qu'un refus nu — c'est le service worker qui sait pourquoi.
    const navigateur = await prepare();
    navigateur.ajouterCadre({ tabId: 1, frameId: 0, champs: champsDeConnexion() });

    const reponse = await remplir(navigateur, ENTREES.sousDomaine);
    assert.equal(reponse.ok, false);
    assert.match(reponse.texte, /origine/i);
    assert.match(reponse.texte, /probable/i);
    riensSecretVersLesCadres(navigateur);
  });

  it("sonde la page sans en rapporter aucune valeur de champ", async () => {
    const navigateur = await prepare();
    const cadre = navigateur.ajouterCadre({ tabId: 1, frameId: 0, champs: champsDeConnexion() });
    cadre.document.champs[1].value = "ce-que-l-utilisateur-a-tape";

    const etat = await navigateur.fenetre({ sujet: "etat", tabId: 1, url: URL_ONGLET });
    assert.equal(etat.page.ok, true);
    assert.equal(etat.page.aMotDePasse, true);
    assert.equal(JSON.stringify(etat).includes("ce-que-l-utilisateur-a-tape"), false);
    assert.equal(JSON.stringify(etat).includes(MOT_DE_PASSE_DEMO), false);
  });
});
