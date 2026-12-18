/*
 * La proposition d'enregistrement, jouée en entier — **y compris la navigation
 * qui la faisait disparaître.**
 *
 * Le défaut que ce fichier existe pour épingler : le script de contenu relevait
 * les champs pendant l'événement `submit`, ce qui marchait, puis remettait l'invite
 * à un tour de boucle plus tard. Sur une connexion ordinaire la page a déjà navigué
 * à cet instant, le script de contenu est détruit, et l'invite meurt avec lui. Le
 * propriétaire du coffre n'a donc jamais pu enregistrer un mot de passe.
 *
 * Ce que ces tests établissent, dans l'ordre où ils comptent :
 *
 *  1. l'observation survit à la navigation, et l'invite paraît sur la page
 *     d'arrivée ;
 *  2. l'entrée créée porte l'origine **où le mot de passe a été saisi**, jamais
 *     celle de la page qui affiche l'invite — et le mot de passe écrit est bien
 *     celui qui a été tapé, ce qui se vérifie en le faisant ressortir du faux
 *     coffre par un remplissage ;
 *  3. rien n'est écrit sans un clic (docs/design.md §6.3) ;
 *  4. ce qui est retenu est borné : une proposition par onglet, une échéance,
 *     effacée dès qu'elle a servi, dès qu'on la refuse, dès que l'onglet se ferme ;
 *  5. le mot de passe saisi ne repart jamais vers une page, pas même vers celle
 *     qui l'a saisi.
 *
 * Le faux navigateur exécute les **vrais** fichiers : le service worker est importé
 * tel quel, le script de contenu est exécuté tel quel dans le contexte de chaque
 * cadre (`faux-navigateur.js`).
 */

import { strict as assert } from "node:assert";
import { describe, it } from "node:test";

import { champsAvecCodeUnique, champsDeConnexion, creerFauxNavigateur } from "./faux-navigateur.js";
import { VIE_PROPOSITION, creerJournalDesPropositions } from "../src/arriere-plan/propositions.js";
import { SUJETS_DE_CADRE, SUJETS_DE_PROPOSITION } from "../src/commun/protocole.js";

/** Là où l'utilisateur se connecte. */
const SAISIE = "https://connexion.sidvault.invalid";
/** Là où le site le dépose ensuite — cas courant, pas cas tordu. */
const ARRIVEE = "https://espace.sidvault.invalid";
/** L'origine sur laquelle le faux coffre porte déjà des entrées. */
const DEMO = "https://demo.sidvault.invalid";

const NOM = "camille";
const MOT_DE_PASSE = "saisi-a-la-main-pas-du-coffre";

/** Un navigateur avec un faux coffre ouvert. */
async function prepare() {
  const navigateur = await creerFauxNavigateur();
  await navigateur.ouvrirLeCoffre();
  return navigateur;
}

/** Ouvre une page de connexion et y tape des identifiants. */
async function seConnecter(navigateur, { origine = SAISIE, nom = NOM, motDePasse = MOT_DE_PASSE } = {}) {
  const cadre = navigateur.ajouterCadre({ tabId: 1, frameId: 0, origine, champs: champsDeConnexion() });
  await navigateur.taper(cadre, 0, nom);
  await navigateur.taper(cadre, 1, motDePasse);
  return cadre;
}

/** Entrées que le faux coffre reconnaît pour cette origine. */
async function entreesDe(navigateur, origine) {
  const etat = await navigateur.fenetre({ sujet: "etat", tabId: 9999, url: `${origine}/` });
  return etat?.exactes ?? [];
}

/**
 * Le contrôle qui doit valoir dans **tous** les tests de ce fichier.
 *
 * Un mot de passe saisi n'a pas plus à partir vers un cadre qu'un mot de passe
 * sorti du coffre. Et le message qui réveille l'invite ne porte aucun champ.
 */
function riensSecretVersLesCadres(navigateur) {
  const texte = navigateur.texteDesEnvois();
  assert.equal(texte.includes(MOT_DE_PASSE), false, "un mot de passe saisi est parti vers un cadre");
  assert.equal(texte.includes("motDePasse"), false, "un champ de mot de passe est parti vers un cadre");
  for (const sujet of navigateur.sujetsEnvoyes()) {
    assert.ok(Object.values(SUJETS_DE_CADRE).includes(sujet), `sujet inattendu : ${sujet}`);
  }
  for (const envoi of navigateur.versLesCadres) {
    if (envoi.message?.sujet !== SUJETS_DE_CADRE.proposition) continue;
    assert.deepEqual(Object.keys(envoi.message), ["sujet"], "le réveil de l'invite porte un champ");
    assert.deepEqual(envoi.options, { frameId: 0 }, "le réveil a été diffusé à tous les cadres");
  }
}

describe("la proposition survit à la navigation", () => {
  it("affiche l'invite sur la page d'arrivée, alors que la page de connexion a disparu", async () => {
    const navigateur = await prepare();
    const connexion = await seConnecter(navigateur);

    // Sans `await` : la soumission et la disparition de la page se suivent de si
    // près qu'il ne doit rien y avoir entre les deux. C'est exactement le cas que
    // l'ancienne forme perdait.
    connexion.document.declencher("submit", connexion.document.champs[0]);
    const arrivee = await navigateur.naviguer({ tabId: 1, origine: ARRIVEE });

    const invite = await navigateur.attendreLInvite(arrivee);
    assert.match(invite.texte, /Enregistrer dans SidVault/);
    assert.equal(navigateur.invite(connexion), null, "l'ancienne page n'existe plus");
    riensSecretVersLesCadres(navigateur);
  });

  it("nomme l'origine de la saisie, et dit que la page affichée n'est pas celle-là", async () => {
    // Une invite qui demanderait « enregistrer ce mot de passe ? » sans dire pour
    // qui, posée sur une autre page que celle de la connexion, invite à la méprise.
    const navigateur = await prepare();
    const connexion = await seConnecter(navigateur);
    connexion.document.declencher("submit", null);
    const arrivee = await navigateur.naviguer({ tabId: 1, origine: ARRIVEE });

    const invite = await navigateur.attendreLInvite(arrivee);
    assert.ok(invite.texte.includes(SAISIE), "l'origine de la saisie n'est pas nommée");
    assert.ok(invite.texte.includes(ARRIVEE), "la page affichée n'est pas nommée");
    assert.match(invite.texte, /saisi sur/);
  });

  it("rend l'invite de nouveau sur la page suivante, une connexion pouvant rebondir plusieurs fois", async () => {
    const navigateur = await prepare();
    const connexion = await seConnecter(navigateur);
    connexion.document.declencher("submit", null);

    // Un fournisseur d'identité au milieu, puis la page finale. L'invite doit
    // paraître sur celle où le propriétaire s'arrête, pas seulement sur la première.
    await navigateur.naviguer({ tabId: 1, origine: "https://sso.sidvault.invalid" });
    const arrivee = await navigateur.naviguer({ tabId: 1, origine: ARRIVEE });

    const invite = await navigateur.attendreLInvite(arrivee);
    assert.ok(invite.texte.includes(SAISIE));
  });

  it("se tait sur une page où le script de contenu n'existe pas, sans perdre la proposition", async () => {
    const navigateur = await prepare();
    const connexion = await seConnecter(navigateur);
    connexion.document.declencher("submit", null);

    // `origine: null` : une page où rien n'est injecté, une page http par exemple.
    await navigateur.naviguer({ tabId: 1, origine: null });
    await navigateur.reposer();

    const arrivee = await navigateur.naviguer({ tabId: 1, origine: ARRIVEE });
    const invite = await navigateur.attendreLInvite(arrivee);
    assert.ok(invite.texte.includes(SAISIE));
  });

  it("garde l'invite dans une racine fantôme fermée", async () => {
    const navigateur = await prepare();
    const connexion = await seConnecter(navigateur);
    connexion.document.declencher("submit", null);
    const arrivee = await navigateur.naviguer({ tabId: 1, origine: ARRIVEE });

    const invite = await navigateur.attendreLInvite(arrivee);
    assert.equal(invite.modeDOmbre, "closed");
  });
});

describe("l'origine enregistrée est celle de la saisie", () => {
  it("crée l'entrée pour l'origine de la connexion, jamais pour celle de la page d'arrivée", async () => {
    const navigateur = await prepare();
    const connexion = await seConnecter(navigateur);
    connexion.document.declencher("submit", null);
    const arrivee = await navigateur.naviguer({ tabId: 1, origine: ARRIVEE });

    const invite = await navigateur.attendreLInvite(arrivee);
    await invite.bouton("Enregistrer").declencher("click");

    const chezLaSaisie = await entreesDe(navigateur, SAISIE);
    assert.equal(chezLaSaisie.length, 1);
    assert.deepEqual(chezLaSaisie[0].urls, [SAISIE]);
    assert.equal(chezLaSaisie[0].username, NOM);

    // Le point qui compte : rien n'a été rattaché à l'origine d'arrivée. Une entrée
    // écrite là aurait une origine qui ne correspondrait plus jamais, et serait
    // rattachée à un site contre lequel personne ne s'est authentifié.
    assert.deepEqual(await entreesDe(navigateur, ARRIVEE), []);
    riensSecretVersLesCadres(navigateur);
  });

  it("écrit le mot de passe qui a été tapé, ce que le coffre rend en le remplissant", async () => {
    const navigateur = await prepare();
    const connexion = await seConnecter(navigateur);
    connexion.document.declencher("submit", null);
    const arrivee = await navigateur.naviguer({ tabId: 1, origine: ARRIVEE });
    const invite = await navigateur.attendreLInvite(arrivee);
    await invite.bouton("Enregistrer").declencher("click");

    const [entree] = await entreesDe(navigateur, SAISIE);

    // Retour sur l'origine de la saisie, et remplissage de l'entrée nouvellement
    // créée : le faux agent ne la servirait pas si son URL ne correspondait pas
    // exactement, et la valeur posée dans le champ est celle qui a été écrite.
    const retour = await navigateur.naviguer({
      tabId: 1,
      origine: SAISIE,
      champs: champsDeConnexion(),
    });
    const reponse = await navigateur.fenetre({
      sujet: "remplir",
      tabId: 1,
      url: `${SAISIE}/connexion`,
      id: entree.id,
    });

    assert.equal(reponse.ok, true);
    assert.deepEqual(navigateur.valeurs(retour), [NOM, MOT_DE_PASSE]);
  });

  it("ne propose rien depuis un cadre qui ne partage pas l'origine du sommet", async () => {
    const navigateur = await prepare();
    navigateur.ajouterCadre({ tabId: 1, frameId: 0, origine: SAISIE, champs: [] });
    const tiers = navigateur.ajouterCadre({
      tabId: 1,
      frameId: 3,
      origine: "https://malveillant.invalid",
      origineDuSommet: SAISIE,
      champs: champsDeConnexion(),
    });
    await navigateur.taper(tiers, 0, NOM);
    await navigateur.taper(tiers, 1, MOT_DE_PASSE);
    await navigateur.soumettre(tiers);

    const arrivee = await navigateur.naviguer({ tabId: 1, origine: ARRIVEE });
    await navigateur.reposer();
    assert.equal(navigateur.invite(arrivee), null);

    const capture = navigateur.versLeWorker.filter(
      (m) => m.message.sujet === SUJETS_DE_PROPOSITION.capturer,
    );
    assert.equal(capture.length, 0, "un cadre tiers a confié une saisie");
  });

  it("ne sert le contenu d'une proposition qu'au cadre de premier niveau", async () => {
    const navigateur = await prepare();
    const connexion = await seConnecter(navigateur);
    connexion.document.declencher("submit", null);
    await navigateur.naviguer({ tabId: 1, origine: ARRIVEE });

    const imbrique = navigateur.ajouterCadre({
      tabId: 1,
      frameId: 7,
      origine: "https://malveillant.invalid",
      origineDuSommet: ARRIVEE,
      script: false,
    });
    const refus = await navigateur.depuisLeCadre(imbrique, {
      sujet: SUJETS_DE_PROPOSITION.reclamer,
    });

    assert.equal(refus.ok, false);
    assert.deepEqual(Object.keys(refus), ["ok"]);
    assert.equal(JSON.stringify(refus).includes(SAISIE), false, "une iframe a appris l'origine");
  });

  it("ne rend jamais le mot de passe au cadre qui affiche l'invite", async () => {
    const navigateur = await prepare();
    const connexion = await seConnecter(navigateur);
    connexion.document.declencher("submit", null);
    const arrivee = await navigateur.naviguer({ tabId: 1, origine: ARRIVEE });
    const invite = await navigateur.attendreLInvite(arrivee);

    // Ce que la page affiche, d'abord : ni le mot de passe, ni un champ pour lui.
    assert.equal(invite.texte.includes(MOT_DE_PASSE), false);

    // Puis la réponse elle-même, réclamée une seconde fois depuis le cadre : une
    // origine, un nom d'utilisateur, une action, un score de force. Rien de plus
    // — et surtout pas le mot de passe qui a produit ce score.
    const contenu = await navigateur.depuisLeCadre(arrivee, {
      sujet: SUJETS_DE_PROPOSITION.reclamer,
    });
    assert.equal(contenu.ok, true);
    assert.deepEqual(Object.keys(contenu).sort(), [
      "action",
      "forceMotDePasse",
      "identifiant",
      "ok",
      "origine",
      "verrouille",
    ]);
    assert.equal(JSON.stringify(contenu).includes(MOT_DE_PASSE), false);
  });

  it("le score de force ne permet de reconstruire aucun caractère du mot de passe", async () => {
    const navigateur = await prepare();
    const connexion = await seConnecter(navigateur);
    connexion.document.declencher("submit", null);
    const arrivee = await navigateur.naviguer({ tabId: 1, origine: ARRIVEE });
    const contenu = await navigateur.depuisLeCadre(arrivee, {
      sujet: SUJETS_DE_PROPOSITION.reclamer,
    });
    assert.equal(typeof contenu.forceMotDePasse, "number");
    assert.ok(contenu.forceMotDePasse >= 0 && contenu.forceMotDePasse <= 4, contenu.forceMotDePasse);
  });
});

describe("rien n'est écrit sans un clic", () => {
  it("n'écrit rien tant que le bouton n'a pas été cliqué", async () => {
    const navigateur = await prepare();
    const connexion = await seConnecter(navigateur);
    connexion.document.declencher("submit", null);
    const arrivee = await navigateur.naviguer({ tabId: 1, origine: ARRIVEE });

    const invite = await navigateur.attendreLInvite(arrivee);
    // L'invite est là, la proposition attend, plusieurs chargements de page ont eu
    // lieu — et le coffre n'a rien reçu.
    await navigateur.chargementTermine(1);
    await navigateur.reposer();
    assert.deepEqual(await entreesDe(navigateur, SAISIE), []);

    await invite.bouton("Enregistrer").declencher("click");
    assert.equal((await entreesDe(navigateur, SAISIE)).length, 1);
  });

  it("n'écrit rien quand le propriétaire refuse, et oublie sur-le-champ", async () => {
    const navigateur = await prepare();
    const connexion = await seConnecter(navigateur);
    connexion.document.declencher("submit", null);
    const arrivee = await navigateur.naviguer({ tabId: 1, origine: ARRIVEE });

    const invite = await navigateur.attendreLInvite(arrivee);
    await invite.bouton("Pas maintenant").declencher("click");
    await navigateur.reposer();

    assert.deepEqual(await entreesDe(navigateur, SAISIE), []);
    assert.equal(navigateur.pastille(1), "", "la pastille survit à un refus");

    const apres = await navigateur.depuisLeCadre(arrivee, { sujet: SUJETS_DE_PROPOSITION.reclamer });
    assert.equal(apres.ok, false, "la proposition a survécu au refus");
  });

  it("se tait sur le formulaire que SidVault vient de remplir et que personne n'a touché", async () => {
    // La règle existait déjà et ne doit pas se perdre : ce que le coffre vient de
    // livrer n'a pas à être proposé à l'enregistrement.
    const navigateur = await prepare();
    const cadre = navigateur.ajouterCadre({
      tabId: 1,
      frameId: 0,
      origine: DEMO,
      champs: champsDeConnexion(),
    });
    const rempli = await navigateur.fenetre({
      sujet: "remplir",
      tabId: 1,
      url: `${DEMO}/connexion`,
      id: "11111111111111111111111111111111",
    });
    assert.equal(rempli.ok, true);

    cadre.document.declencher("submit", null);
    const arrivee = await navigateur.naviguer({ tabId: 1, origine: ARRIVEE });
    await navigateur.reposer();

    assert.equal(navigateur.invite(arrivee), null);
    assert.equal(navigateur.pastille(1), "");
  });

  it("se tait aussi quand un code à usage unique a été posé après le remplissage", async () => {
    /*
     * L'enchaînement complet d'une connexion à deux facteurs faite depuis SidVault.
     * Les événements `input` que la pose du code émet ne doivent pas effacer la
     * trace « ce formulaire vient du coffre » : sans quoi la soumission proposerait
     * d'enregistrer le mot de passe que le coffre venait de livrer. Le drapeau qui
     * l'empêche existait déjà mais n'était lu nulle part.
     */
    const navigateur = await prepare();
    const cadre = navigateur.ajouterCadre({
      tabId: 1,
      frameId: 0,
      origine: DEMO,
      champs: champsAvecCodeUnique(),
    });
    const demande = { tabId: 1, url: `${DEMO}/connexion`, id: "11111111111111111111111111111111" };
    assert.equal((await navigateur.fenetre({ sujet: "remplir", ...demande })).ok, true);
    assert.equal((await navigateur.fenetre({ sujet: "codeTotp", ...demande })).ok, true);

    cadre.document.declencher("submit", null);
    const arrivee = await navigateur.naviguer({ tabId: 1, origine: ARRIVEE });
    await navigateur.reposer();

    assert.equal(navigateur.invite(arrivee), null);
    assert.equal(navigateur.pastille(1), "");
  });

  it("informe sans offrir d'écriture quand l'entrée est déjà connue pour cette origine", async () => {
    const navigateur = await prepare();
    const cadre = await seConnecter(navigateur, { origine: DEMO, nom: "admin" });
    cadre.document.declencher("submit", null);
    const arrivee = await navigateur.naviguer({ tabId: 1, origine: ARRIVEE });

    const invite = await navigateur.attendreLInvite(arrivee);
    assert.match(invite.texte, /Entrée déjà connue/);
    assert.deepEqual(
      invite.boutons.map((b) => b.textContent),
      ["Fermer"],
      "une entrée existante n'est pas modifiée depuis le navigateur",
    );
  });
});

describe("ce qui est retenu est borné", () => {
  it("pose une pastille tant qu'une proposition attend, et la retire dès qu'elle a servi", async () => {
    const navigateur = await prepare();
    assert.equal(navigateur.pastille(1), "");

    const connexion = await seConnecter(navigateur);
    connexion.document.declencher("submit", null);
    await navigateur.reposer(5);
    assert.equal(navigateur.pastille(1), "1");

    // Chrome retire l'état par onglet de l'action à chaque changement de document :
    // la pastille doit être reposée après la navigation, sans quoi elle serait vide
    // là où elle a le plus de sens. Trouvé en pilotant, pas en lisant.
    const arrivee = await navigateur.naviguer({ tabId: 1, origine: ARRIVEE });
    const invite = await navigateur.attendreLInvite(arrivee);
    assert.equal(navigateur.pastille(1), "1", "la pastille n'a pas été reposée après la navigation");

    await invite.bouton("Enregistrer").declencher("click");
    await navigateur.reposer();

    assert.equal(navigateur.pastille(1), "");
  });

  it("ne tient d'écouteur d'onglet que pendant qu'une proposition attend", async () => {
    /*
     * Deux raisons, et la seconde vaut mieux que la première : un écouteur posé en
     * permanence réveillerait le service worker à chaque chargement de page de
     * chaque onglet, et Manifest V3 ne ressuscite un service worker arrêté que pour
     * les écouteurs déclarés au premier niveau du module. Posés à l'exécution, ils
     * ne le ressuscitent pas — et c'est voulu : un service worker arrêté a perdu la
     * proposition, et le réveiller pour une invite qu'il ne peut plus remplir serait
     * absurde.
     */
    const navigateur = await prepare();
    assert.equal(navigateur.ecouteursDOnglet(), 0, "des écouteurs traînent sans rien à attendre");

    const connexion = await seConnecter(navigateur);
    connexion.document.declencher("submit", null);
    await navigateur.reposer(5);
    assert.ok(navigateur.ecouteursDOnglet() > 0, "personne n'écoute la navigation à venir");

    const arrivee = await navigateur.naviguer({ tabId: 1, origine: ARRIVEE });
    const invite = await navigateur.attendreLInvite(arrivee);
    await invite.bouton("Pas maintenant").declencher("click");
    await navigateur.reposer();

    assert.equal(navigateur.ecouteursDOnglet(), 0, "les écouteurs survivent à la proposition");
  });

  it("efface la proposition quand l'onglet se ferme", async () => {
    const navigateur = await prepare();
    const connexion = await seConnecter(navigateur);
    connexion.document.declencher("submit", null);
    await navigateur.reposer(5);

    await navigateur.fermerLOnglet(1);

    // Le même numéro d'onglet est réattribué : rien de ce qui précède ne doit
    // reparaître dans la page d'un autre.
    const ailleurs = await navigateur.naviguer({ tabId: 1, origine: ARRIVEE });
    await navigateur.reposer();
    assert.equal(navigateur.invite(ailleurs), null);

    const apres = await navigateur.depuisLeCadre(ailleurs, {
      sujet: SUJETS_DE_PROPOSITION.reclamer,
    });
    assert.equal(apres.ok, false);
  });

  it("ne garde qu'une proposition par onglet : la dernière saisie remplace la précédente", async () => {
    const navigateur = await prepare();

    const premiere = await seConnecter(navigateur, { motDePasse: "premier-mot-de-passe" });
    premiere.document.declencher("submit", null);
    await navigateur.reposer(5);

    // Deuxième connexion dans le même onglet, sur la même origine, avant d'avoir
    // répondu à la première invite.
    await navigateur.naviguer({ tabId: 1, origine: null });
    const seconde = await seConnecter(navigateur, { nom: "paul", motDePasse: MOT_DE_PASSE });
    seconde.document.declencher("submit", null);

    const arrivee = await navigateur.naviguer({ tabId: 1, origine: ARRIVEE });
    const invite = await navigateur.attendreLInvite(arrivee);
    assert.equal(invite.champNom.value, "paul", "c'est la première saisie qui a survécu");

    await invite.bouton("Enregistrer").declencher("click");
    const chez = await entreesDe(navigateur, SAISIE);
    assert.equal(chez.length, 1, "deux propositions ont vécu dans le même onglet");

    // Et c'est bien le second mot de passe qui a été écrit.
    const retour = await navigateur.naviguer({
      tabId: 1,
      origine: SAISIE,
      champs: champsDeConnexion(),
    });
    await navigateur.fenetre({
      sujet: "remplir",
      tabId: 1,
      url: `${SAISIE}/connexion`,
      id: chez[0].id,
    });
    assert.deepEqual(navigateur.valeurs(retour), ["paul", MOT_DE_PASSE]);
  });

  it("garde chaque onglet pour lui", async () => {
    const navigateur = await prepare();
    const premier = await seConnecter(navigateur);
    premier.document.declencher("submit", null);
    await navigateur.reposer(5);

    const autre = navigateur.ajouterCadre({ tabId: 2, frameId: 0, origine: ARRIVEE, champs: [] });
    await navigateur.chargementTermine(2);
    await navigateur.reposer();

    assert.equal(navigateur.invite(autre), null, "un autre onglet a reçu l'invite");
    assert.equal(navigateur.pastille(2), "");
    assert.equal(navigateur.pastille(1), "1");
  });
});

describe("la soumission molle des applications monopage", () => {
  it("propose quand le champ de mot de passe disparaît sans navigation", async () => {
    const navigateur = await prepare();
    const cadre = await seConnecter(navigateur);

    await navigateur.entrer(cadre, 1);
    // Le formulaire s'efface : l'application a pris la main sans naviguer.
    await navigateur.retirerLesChamps(cadre);

    const invite = await navigateur.attendreLInvite(cadre);
    assert.ok(invite.texte.includes(SAISIE));
    riensSecretVersLesCadres(navigateur);
  });

  it("propose sur la page suivante quand l'application finit par vraiment naviguer", async () => {
    // Le même défaut que la soumission dure, en plus discret : l'application
    // monopage qui navigue après son appel réseau détruisait le script de contenu
    // avant le contrôle différé.
    const navigateur = await prepare();
    const cadre = await seConnecter(navigateur);

    await navigateur.cliquerSurUnBouton(cadre);
    await navigateur.quitterLaPage(cadre);
    const arrivee = await navigateur.naviguer({ tabId: 1, origine: ARRIVEE });

    const invite = await navigateur.attendreLInvite(arrivee);
    assert.ok(invite.texte.includes(SAISIE));
  });

  it("reprend la saisie quand rien n'a été soumis", async () => {
    const navigateur = await prepare();
    const cadre = await seConnecter(navigateur);

    // Un Entrée qui ne soumet rien : le champ de mot de passe est toujours là au
    // moment du contrôle. On attend que ce contrôle ait vraiment couru — conclure
    // avant les sept cents millisecondes serait conclure sans rien avoir vu.
    await navigateur.entrer(cadre, 0);
    await navigateur.patienter(900);
    await navigateur.reposer();
    assert.equal(navigateur.invite(cadre), null);
    assert.equal(navigateur.pastille(1), "");

    const arrivee = await navigateur.naviguer({ tabId: 1, origine: ARRIVEE });
    await navigateur.reposer();
    assert.equal(navigateur.invite(arrivee), null, "une saisie reprise a reparu");
  });

  it("ne reprend pas une saisie qu'un vrai `submit` a confirmée entre-temps", async () => {
    // Le clic sur le bouton de soumission déclenche les deux chemins : le contrôle
    // différé du clic ne doit pas effacer ce que le `submit` a déposé pour de bon.
    const navigateur = await prepare();
    const cadre = await seConnecter(navigateur);

    await navigateur.cliquerSurUnBouton(cadre);
    cadre.document.declencher("submit", null);
    await navigateur.patienter(900);
    await navigateur.reposer();

    const invite = await navigateur.attendreLInvite(cadre);
    assert.ok(invite.texte.includes(SAISIE));
    assert.equal(navigateur.pastille(1), "1");
  });
});

/*
 * L'échéance ne se vérifie pas de bout en bout sans attendre quatre-vingt-dix
 * secondes. Elle se vérifie ici, sur le registre lui-même, avec une horloge
 * injectée — la même méthode que `autorisations.test.js` emploie pour les dix
 * secondes d'une autorisation de remplissage.
 */
describe("le registre des propositions", () => {
  /** Un registre dont l'horloge est tenue à la main. */
  function registre(vie = 1000) {
    let maintenant = 0;
    const journal = creerJournalDesPropositions({ horloge: () => maintenant, vie });
    return {
      journal,
      avancer(millisecondes) {
        maintenant += millisecondes;
      },
    };
  }

  const saisie = { tabId: 1, origine: SAISIE, identifiant: NOM, motDePasse: MOT_DE_PASSE };

  it("borne la vie d'une proposition à quatre-vingt-dix secondes", () => {
    // Plus courte que les deux minutes de l'ancien tampon du script de contenu,
    // parce que celui-ci mourait de toute façon avec sa page et que celle-ci est
    // désormais la seule borne qui existe.
    assert.equal(VIE_PROPOSITION, 90_000);
  });

  it("rend la proposition avant l'échéance, et plus rien après", () => {
    const { journal, avancer } = registre(1000);
    journal.deposer(saisie);

    avancer(999);
    assert.equal(journal.apercu(1).origine, SAISIE);
    assert.equal(journal.pourEcriture(1).motDePasse, MOT_DE_PASSE);

    avancer(1);
    assert.equal(journal.apercu(1), null);
    assert.equal(journal.pourEcriture(1), null);
    assert.equal(journal.taille(), 0, "la proposition périmée traîne encore en mémoire");
  });

  it("ne repousse jamais l'échéance, ni par une confirmation ni par une lecture", () => {
    const { journal, avancer } = registre(1000);
    journal.deposer({ ...saisie, provisoire: true });

    avancer(900);
    assert.equal(journal.confirmer(1), true);
    journal.apercu(1);
    journal.pourEcriture(1);

    avancer(100);
    assert.equal(journal.apercu(1), null, "l'échéance a été repoussée");
  });

  it("n'en garde qu'une par onglet, la dernière", () => {
    const { journal } = registre();
    journal.deposer(saisie);
    journal.deposer({ ...saisie, identifiant: "paul", motDePasse: "autre" });
    journal.deposer({ tabId: 2, origine: ARRIVEE, identifiant: "x", motDePasse: "encore" });

    assert.equal(journal.taille(), 2);
    assert.equal(journal.apercu(1).identifiant, "paul");
    assert.equal(journal.pourEcriture(1).motDePasse, "autre");
  });

  it("ne présente pas une saisie provisoire avant sa confirmation", () => {
    const { journal } = registre();
    journal.deposer({ ...saisie, provisoire: true });
    assert.equal(journal.apercu(1), null);
    assert.equal(journal.pourEcriture(1), null);

    journal.confirmer(1);
    assert.equal(journal.apercu(1).origine, SAISIE);
  });

  it("ne reprend qu'une saisie provisoire, jamais une proposition confirmée", () => {
    const { journal } = registre();
    journal.deposer({ ...saisie, provisoire: true });
    assert.equal(journal.retirer(1), true);
    assert.equal(journal.taille(), 0);

    journal.deposer(saisie);
    assert.equal(journal.retirer(1), false);
    assert.equal(journal.apercu(1).origine, SAISIE);
  });

  it("refuse de ranger une saisie sans onglet, sans origine ou sans mot de passe", () => {
    const { journal } = registre();
    assert.equal(journal.deposer({ ...saisie, tabId: undefined }), false);
    assert.equal(journal.deposer({ ...saisie, tabId: null }), false);
    assert.equal(journal.deposer({ ...saisie, origine: "" }), false);
    assert.equal(journal.deposer({ ...saisie, origine: null }), false);
    assert.equal(journal.deposer({ ...saisie, motDePasse: "" }), false);
    assert.equal(journal.deposer({ ...saisie, motDePasse: undefined }), false);
    assert.equal(journal.taille(), 0);
  });

  it("oublie sur commande, quel que soit l'état", () => {
    const { journal } = registre();
    journal.deposer(saisie);
    assert.equal(journal.oublier(1), true);
    assert.equal(journal.oublier(1), false);
    assert.equal(journal.apercu(1), null);
  });

  it("ne rend rien pour un onglet dont rien n'a été déposé", () => {
    const { journal } = registre();
    journal.deposer(saisie);
    for (const tabId of [2, undefined, null, "1"]) {
      assert.equal(journal.apercu(tabId), null, String(tabId));
      assert.equal(journal.pourEcriture(tabId), null, String(tabId));
      assert.equal(journal.confirmer(tabId), false, String(tabId));
    }
  });
});

describe("la proposition, depuis la fenêtre de l'extension", () => {
  /*
   * L'invite dans la page meurt avec elle. La fenêtre de l'extension doit pouvoir
   * la reprendre, sans jamais recevoir le mot de passe et sans qu'une page puisse
   * se servir de ces sujets.
   */
  async function propositionEnAttente() {
    const navigateur = await prepare();
    const connexion = await seConnecter(navigateur);
    connexion.document.declencher("submit", null);
    // Une page d'arrivée sans script de contenu : l'invite n'y paraîtra jamais.
    await navigateur.naviguer({ tabId: 1, origine: null });
    await navigateur.reposer();
    return navigateur;
  }

  it("présente la proposition à la fenêtre, sans le mot de passe", async () => {
    const navigateur = await propositionEnAttente();
    const proposition = await navigateur.fenetre({ sujet: "propositionFenetre", tabId: 1 });
    assert.equal(proposition.ok, true);
    assert.equal(proposition.origine, SAISIE);
    assert.equal(proposition.identifiant, NOM);
    assert.equal(proposition.action, "creation");
    assert.equal(JSON.stringify(proposition).includes(MOT_DE_PASSE), false);
  });

  it("enregistre depuis la fenêtre, pour l'origine de la saisie, puis oublie la proposition", async () => {
    const navigateur = await propositionEnAttente();
    const reponse = await navigateur.fenetre({
      sujet: "enregistrerPropositionFenetre",
      tabId: 1,
      identifiant: `${NOM}.corrige`,
    });
    assert.equal(reponse.ok, true);

    const entrees = await entreesDe(navigateur, SAISIE);
    assert.equal(entrees.length, 1);
    assert.equal(entrees[0].username, `${NOM}.corrige`);
    assert.equal(navigateur.pastille(1), "");
    assert.equal((await navigateur.fenetre({ sujet: "propositionFenetre", tabId: 1 })).ok, false);
    riensSecretVersLesCadres(navigateur);
  });

  it("ignore depuis la fenêtre : rien n'est écrit et la pastille disparaît", async () => {
    const navigateur = await propositionEnAttente();
    assert.equal(navigateur.pastille(1), "1");
    const reponse = await navigateur.fenetre({ sujet: "abandonnerPropositionFenetre", tabId: 1 });
    assert.equal(reponse.ok, true);
    assert.deepEqual(await entreesDe(navigateur, SAISIE), []);
    assert.equal(navigateur.pastille(1), "");
  });

  it("refuse ces sujets à une page", async () => {
    const navigateur = await prepare();
    const connexion = await seConnecter(navigateur);
    connexion.document.declencher("submit", null);
    const arrivee = await navigateur.naviguer({ tabId: 1, origine: ARRIVEE });
    for (const sujet of ["propositionFenetre", "enregistrerPropositionFenetre", "abandonnerPropositionFenetre"]) {
      const reponse = await navigateur.depuisLeCadre(arrivee, { sujet, tabId: 1 });
      assert.equal(reponse.ok, false, sujet);
      assert.equal("origine" in reponse, false, sujet);
    }
    assert.deepEqual(await entreesDe(navigateur, SAISIE), []);
  });
});
