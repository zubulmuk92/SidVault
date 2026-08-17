/*
 * Service worker. Il fait trois choses, et rien de plus :
 *
 *  1. il calcule l'origine depuis l'URL que le navigateur rapporte, et jamais
 *     depuis un contenu de page (docs/design.md §6.2 point 3) ;
 *  2. il parle au relais par `transport.js`, la seule couture du projet ;
 *  3. il sert au cadre autorisé, et à lui seul, ce que le relais renvoie.
 *
 * **Faire transiter, pas retenir.** Un mot de passe reçu pour un remplissage
 * traverse `servirLeSecret()` dans une variable locale, repart comme réponse à la
 * demande du cadre, et disparaît avec la portée de la fonction. Aucune variable
 * de module ne le garde, aucun cache ne l'indexe, rien ne le journalise. Aucun
 * `console.log` de ce fichier ne reçoit d'objet venant du relais ou de la page :
 * une trace de pile qui porte un mot de passe est une fuite, et la console se
 * lit.
 *
 * **Le secret ne part jamais vers la page : il est réclamé.** C'était l'inverse,
 * et c'était un défaut. Le service worker envoyait le mot de passe dans un
 * message adressé à l'onglet, et son repli — parler à tous les cadres quand le
 * cadre principal se tait — le recopiait dans le script de contenu de chaque
 * cadre, cadres d'origine tierce compris. Désormais il envoie une **autorisation
 * sans secret**, le cadre à la fois autorisé et capable réclame, et la réponse ne
 * part qu'à lui : Chrome ne route une réponse que vers l'expéditeur de la
 * demande. Ce que cette inversion exige en échange est un registre
 * d'autorisations, sans quoi ce fichier serait un oracle à secrets pour n'importe
 * quel cadre — voir `autorisations.js`, et `vers-la-page.js` pour l'autre moitié.
 *
 * L'origine calculée ici est une **entrée non fiable** du point de vue de
 * l'agent, qui la recalcule et décide seul. Ce n'est pas une raison de la
 * calculer approximativement : c'est ce qui évite de proposer à l'utilisateur un
 * remplissage que l'agent refusera.
 */

import {
  ECHECS,
  ETATS,
  GENRES,
  REQUETES,
  SUJETS_DE_CADRE,
  SUJET_RECLAMATION,
  libelleEtat,
  texteEchec,
  texteEchecRemplissage,
} from "../commun/protocole.js";
import { classerEntrees, origineDeLOnglet, texteMotif } from "../commun/origine.js";
import { ACTIONS, decisionEnregistrement, evaluerSoumission } from "../commun/regles-enregistrement.js";
import { EchecTransport, creerTransportNatif } from "./transport.js";
import { creerTransportFactice } from "./transport-factice.js";
import { creerRegistre } from "./autorisations.js";
import { messagePourCadre } from "./vers-la-page.js";

/* ------------------------------------------------------------------ *
 * Transport actif
 *
 * Le transport réel est le défaut, toujours. Le transport de démonstration ne
 * s'active que sur un clic dans la fenêtre et vit dans cette variable : il
 * disparaît donc avec le service worker, ce qui garantit qu'il ne peut pas
 * rester allumé sans qu'on l'ait rallumé à la main. Rien n'est persisté, et
 * l'extension ne demande pas la permission `storage`.
 * ------------------------------------------------------------------ */

let transport = null;
let maquetteDemandee = false;

function transportActif() {
  if (transport === null || transport.maquette !== maquetteDemandee) {
    transport?.fermer?.();
    transport = maquetteDemandee ? creerTransportFactice() : creerTransportNatif();
  }
  return transport;
}

/**
 * Champs de `ListEntries`, tels que `sidvault_proto::message::ListArgs` les
 * définit — et **aucun de plus**.
 *
 * Il n'y a délibérément pas de champ d'origine : le message n'en a pas, et en
 * inventer un que le relais devrait ignorer serait un faux contrat. Conséquence
 * assumée et documentée en docs/extension.md §3 : l'agent renvoie les
 * métadonnées de tout le coffre, et le tri par origine a lieu dans l'extension.
 * Un champ `origin` côté agent réduirait ce que la classe la moins fiable du
 * système reçoit, et c'est demandé là-bas plutôt que simulé ici.
 */
const ARGS_LISTE = Object.freeze({ folder: null, tag: null, search: null });

/**
 * Envoie une requête au relais et normalise l'échec.
 *
 * @returns {Promise<{ok: true, trame: object} | {ok: false, code: string}>}
 */
async function demander(kind, args) {
  try {
    const trame = await transportActif().envoyer({ kind, args });
    if (trame?.ok === true) return { ok: true, trame };
    // `error` vient du relais. Il n'est jamais affiché tel quel : `texteEchec`
    // le traduit, et un code inconnu produit une phrase générique.
    const code = typeof trame?.error === "string" ? trame.error : ECHECS.reponseIllisible;
    return { ok: false, code };
  } catch (echec) {
    if (echec instanceof EchecTransport) return { ok: false, code: echec.code };
    return { ok: false, code: ECHECS.reponseIllisible };
  }
}

/* ------------------------------------------------------------------ *
 * Origine
 * ------------------------------------------------------------------ */

/**
 * Origine d'un onglet.
 *
 * L'URL vient de `chrome.tabs`, appelée dans la fenêtre de l'extension au moment
 * où l'utilisateur l'ouvre — c'est-à-dire au moment où `activeTab` est accordée.
 * Elle est repassée ici telle quelle : elle a été produite par une API du
 * navigateur, jamais par la page.
 */
function origineOuEchec(url) {
  const examen = origineDeLOnglet(url);
  if (!examen.remplissable) {
    return { ok: false, examen, texte: texteMotif(examen.motif) };
  }
  return { ok: true, examen };
}

/* ------------------------------------------------------------------ *
 * Dialogue avec la page
 *
 * Trois sujets sortent d'ici vers un cadre, et aucun ne porte de secret :
 * `sonder`, `diagnostic`, `autoriserRemplissage`. Ce n'est pas une promesse de
 * commentaire : `messagePourCadre` est le seul constructeur de ces messages, il
 * ne connaît que ces trois sujets, et ses gabarits n'ont aucun champ où un
 * secret entrerait (`vers-la-page.js`).
 * ------------------------------------------------------------------ */

/**
 * **Seul appel de `chrome.tabs.sendMessage` de toute l'extension.**
 *
 * Le message envoyé n'est pas celui de l'appelant : il est reconstruit ici par
 * `messagePourCadre`, depuis un gabarit figé. Un secret ne peut donc pas
 * atteindre cette ligne, qu'il y ait un `frameId` ou non — ce qui rend la
 * diffusion à tous les cadres inoffensive, et c'est le but de la manœuvre.
 *
 * Rend `null` plutôt que de lever quand la page ne répond pas : cadre absent,
 * script non injecté, ou cadre qui a délibérément gardé le silence sont
 * indistinguables du côté de l'appelant, et aucun n'est une raison d'arrêter la
 * recherche. Un message hors gabarit, en revanche, **lève** : c'est un défaut de
 * ce fichier, pas un silence de la page, et il ne doit pas se perdre.
 */
async function envoyerAuxCadres(tabId, sujet, details, options) {
  const message = messagePourCadre(sujet, details);
  try {
    const reponse = options
      ? await chrome.tabs.sendMessage(tabId, message, options)
      : await chrome.tabs.sendMessage(tabId, message);
    return reponse ?? null;
  } catch {
    return null;
  }
}

/**
 * Interroge le cadre capable d'agir, et à lui seul.
 *
 * Le cadre principal est toujours `frameId: 0`, ce qui évite d'énumérer les
 * cadres et donc la permission `webNavigation`. On l'interroge d'abord ; s'il se
 * tait, on interroge tous les cadres, et seul un cadre autorisé **et** capable
 * répond alors (voir la longue note de `contenu.js` sur pourquoi les autres se
 * taisent). C'est ce second envoi qui fait fonctionner le formulaire logé dans un
 * sous-cadre de même origine, cas courant et qu'il serait fâcheux de perdre.
 */
async function interrogerLesCadres(tabId, sujet, details) {
  const principal = await envoyerAuxCadres(tabId, sujet, details, { frameId: 0 });
  if (principal?.ok) return principal;
  return await envoyerAuxCadres(tabId, sujet, details);
}

/**
 * Demande aux cadres tiers porteurs d'un formulaire de se nommer.
 *
 * Sert à dire à l'utilisateur **quelle** origine réclame ses identifiants, comme
 * docs/design.md §6.2 point 4 l'exige. Ne remplit rien et ne réclame rien.
 */
async function diagnostiquer(tabId, origine) {
  return await envoyerAuxCadres(tabId, SUJETS_DE_CADRE.diagnostic, { origineAttendue: origine });
}

/** Sonde la page : y a-t-il une cible, et où ? Aucune valeur de champ n'est rendue. */
async function sonderLaPage(tabId, origine) {
  const vu = await interrogerLesCadres(tabId, SUJETS_DE_CADRE.sonder, { origineAttendue: origine });
  if (vu?.ok) return vu;
  const diagnostic = await diagnostiquer(tabId, origine);
  if (diagnostic) return diagnostic;
  return { ok: false, code: ECHECS.aucunChamp };
}

/* ------------------------------------------------------------------ *
 * Opérations demandées par la fenêtre
 * ------------------------------------------------------------------ */

/** État du coffre, origine de l'onglet, candidats, et ce que la page offre. */
async function etatComplet(demande) {
  const examen = origineDeLOnglet(demande.url);
  const base = {
    maquette: maquetteDemandee,
    origine: examen.origine,
    hote: examen.hote,
    remplissable: examen.remplissable,
    motif: examen.motif,
    texteMotif: texteMotif(examen.motif),
  };

  const statut = await demander(REQUETES.statut, {});
  if (!statut.ok) {
    return { ...base, joignable: false, texteEchec: texteEchec(statut.code), codeEchec: statut.code };
  }

  const etat = statut.trame.state;
  const resultat = {
    ...base,
    joignable: true,
    etat,
    libelleEtat: libelleEtat(etat),
    modeManifeste: statut.trame.manifest_mode ?? null,
    exactes: [],
    voisines: [],
    page: null,
  };

  if (etat !== ETATS.deverrouille || !examen.remplissable) return resultat;

  const entrees = await demander(REQUETES.listerEntrees, ARGS_LISTE);
  if (!entrees.ok) {
    return { ...resultat, texteEchec: texteEchec(entrees.code), codeEchec: entrees.code };
  }
  const classees = classerEntrees(examen.origine, entrees.trame.entries ?? []);
  resultat.exactes = classees.exactes;
  resultat.voisines = classees.voisines;

  // Sonder la page dit si un remplissage a une cible. Cela ne remplit rien et
  // ne renvoie aucune valeur de champ — seulement quels rôles ont été trouvés.
  resultat.page = await sonderLaPage(demande.tabId, examen.origine);

  return resultat;
}

/* ------------------------------------------------------------------ *
 * Remplissage : autoriser, puis servir sur demande
 * ------------------------------------------------------------------ */

/**
 * Registre des autorisations en cours.
 *
 * Une variable de module qui ne contient aucun secret : des jetons, des
 * identifiants d'entrée, des origines et une horloge. Elle disparaît avec le
 * service worker, ce qui est la bonne durée de vie pour une promesse de dix
 * secondes.
 */
const registre = creerRegistre();

/**
 * Autorise un remplissage, puis attend le compte rendu du cadre qui l'a fait.
 *
 * **Rien de secret ne sort d'ici.** Le message envoyé dit « tu peux réclamer de
 * quoi remplir l'entrée <id> » ; le secret, lui, ne quittera le service worker
 * que par `servirLeSecret`, en réponse à la demande du cadre autorisé.
 *
 * Ce que l'appelant reçoit vient de trois sources, et l'ordre compte :
 *
 *  1. le compte rendu du cadre, s'il a rempli ;
 *  2. sinon, ce que **le service worker lui-même sait** : le code d'échec que
 *     l'agent a rendu quand le cadre a réclamé. La page n'a pas à le rapporter,
 *     et ne le rapporte pas — un cadre refusé se contente d'un refus nu, ce qui
 *     évite aussi qu'un second cadre de même origine gagne la course avec un
 *     échec alors qu'un premier a rempli ;
 *  3. sinon, une passe de diagnostic, qui nomme le cadre tiers s'il y en a un.
 */
async function autoriserPuisRemplir({ tabId, id, genre, origine }) {
  const jeton = registre.ouvrir({ tabId, id, genre, origine });
  try {
    const rapport = await interrogerLesCadres(tabId, SUJETS_DE_CADRE.autoriser, {
      origineAttendue: origine,
      genre,
      idEntree: id,
      jeton,
    });

    if (rapport?.ok) {
      return genre === GENRES.codeUnique
        ? { ok: true, secondes: registre.annotation(jeton).secondes ?? null }
        : {
            ok: true,
            mode: rapport.mode,
            rempli: rapport.rempli,
            aCodeUnique: rapport.aCodeUnique === true,
          };
    }

    const echec = registre.echec(jeton);
    if (echec !== null) {
      return {
        ok: false,
        texte: genre === GENRES.identifiant ? texteEchecRemplissage(echec) : texteEchec(echec),
      };
    }

    // Servie, sans échec noté et sans compte rendu : le cadre autorisé a bien
    // reçu de quoi remplir et n'a rien dit. On ne prétend pas savoir ce qu'il en
    // a fait.
    if (registre.servie(jeton)) {
      return { ok: false, texte: texteEchec(ECHECS.remplissageNonConfirme) };
    }

    const diagnostic = await diagnostiquer(tabId, origine);
    if (diagnostic) return { ok: false, texte: texteDuRefusDePage(diagnostic) };
    return { ok: false, texte: texteEchec(ECHECS.aucunChamp) };
  } finally {
    // Quoi qu'il arrive : une autorisation ne survit pas au remplissage qu'elle
    // couvrait, même raté, même interrompu par une exception.
    registre.revoquer(jeton);
  }
}

/** Remplit un identifiant. Le secret ne passe pas par ici. */
async function remplir(demande) {
  const origine = origineOuEchec(demande.url);
  if (!origine.ok) return { ok: false, texte: origine.texte };
  return await autoriserPuisRemplir({
    tabId: demande.tabId,
    id: demande.id,
    genre: GENRES.identifiant,
    origine: origine.examen.origine,
  });
}

/**
 * Sert le secret au cadre qui le réclame — **la seule sortie d'un secret vers
 * une page, et c'est une réponse, jamais un envoi.**
 *
 * Ce qui est vérifié avant de demander quoi que ce soit au coffre :
 *
 *  - `expediteur.tab.id` et l'origine du cadre viennent du **navigateur**. Le
 *    message ne dit pas d'où il vient, et ne serait pas cru s'il le disait
 *    (docs/design.md §6.2 point 3) ;
 *  - l'origine du cadre doit être exactement celle autorisée, c'est-à-dire celle
 *    du document de premier niveau. Un cadre d'origine tierce échoue ici, en plus
 *    d'échouer dans `contenu.js` et d'échouer chez l'agent ;
 *  - le jeton, l'entrée et le genre doivent être ceux d'une autorisation vivante,
 *    jamais servie. Un cadre ne peut donc pas réclamer une autre entrée que celle
 *    sur laquelle l'utilisateur a cliqué, ni réclamer deux fois.
 *
 * Le refus est **nu** : `{ ok: false }`, sans motif. Le cadre n'a pas besoin de
 * savoir lequel des contrôles a joué, et le lui dire en ferait un instrument de
 * cartographie. C'est le service worker qui garde le motif, pour sa fenêtre.
 */
async function servirLeSecret(message, expediteur) {
  const jeton = typeof message.jeton === "string" ? message.jeton : "";
  const controle = registre.servir({
    jeton,
    tabId: expediteur?.tab?.id,
    origine: origineDeLExpediteur(expediteur),
    id: message.id,
    genre: message.genre,
  });
  if (!controle.ok) return { ok: false };

  const { id, genre, origine } = controle.autorisation;

  if (genre === GENRES.codeUnique) {
    /*
     * `sidvault_proto::message::TotpArgs` : ces trois champs, sous ces trois
     * noms — les mêmes que `FillArgs`, à l'ordre près.
     *
     * **Le code suit le chemin du mot de passe jusque dans ce qu'il déclare.**
     * Un code à usage unique est le second facteur : c'est lui, et non la
     * graine, qui sert à se connecter, et l'agent le soumet donc aux mêmes
     * règles d'origine (docs/design.md §6.2 point 6). Envoyer les deux origines
     * n'est pas une politesse faite à l'agent : sans elles, il refuse.
     *
     * Les deux viennent du **navigateur**, jamais d'un champ de message ni d'un
     * contenu de page : `top_origin` de l'URL de l'onglet, calculée quand la
     * fenêtre s'est ouverte ; `origin` de l'expéditeur du message, tel que
     * Chrome le remplit. Le registre a déjà refusé le cas où elles diffèrent —
     * l'agent le refuse à son tour, et c'est bien ainsi : une moitié n'est pas
     * la défense.
     */
    const reponse = await demander(REQUETES.codeTotp, {
      id,
      origin: origineDeLExpediteur(expediteur),
      top_origin: origine,
    });
    if (!reponse.ok) {
      registre.noterEchec(jeton, reponse.code);
      return { ok: false };
    }
    registre.annoter(jeton, { secondes: reponse.trame.seconds_remaining ?? null });
    return { ok: true, code: String(reponse.trame.code ?? "") };
  }

  /*
   * `sidvault_proto::message::FillArgs` : ces trois champs, sous ces trois noms,
   * et rien d'autre. Il n'existe aucun champ où écrire un verdict pré-calculé, et
   * c'est structurel plutôt que conventionnel.
   *
   * Les deux origines viennent maintenant **toutes les deux du navigateur** :
   * `top_origin` de l'URL de l'onglet, comme avant ; `origin` de l'expéditeur du
   * message, tel que Chrome le remplit. La version précédente demandait au cadre
   * de déclarer sa propre origine dans un sondage préalable — ce qui marchait,
   * mais faisait passer par un champ de message une valeur que le navigateur sait
   * dire lui-même. L'agent refuse toujours dès que les deux diffèrent
   * (docs/design.md §6.2 point 4) ; il ne les reçoit plus égales par
   * construction, il les reçoit égales parce que le registre a refusé le
   * contraire.
   */
  const reponse = await demander(REQUETES.remplirIdentifiant, {
    origin: origineDeLExpediteur(expediteur),
    id,
    top_origin: origine,
  });
  if (!reponse.ok) {
    registre.noterEchec(jeton, reponse.code);
    return { ok: false };
  }

  // L'agent répond `Response::Secret(RevealedSecret { field, value, username })`
  // — la même forme que `RevealSecret`, avec `username` renseigné pour ce
  // message-là seulement. `value` porte le mot de passe. Il n'est copié nulle
  // part : il part dans la valeur de retour, et la portée se ferme.
  return {
    ok: true,
    identifiant: reponse.trame.username ?? "",
    motDePasse: reponse.trame.value ?? "",
  };
}

/**
 * Origine du cadre qui a envoyé un message, telle que **le navigateur** la dit.
 *
 * `expediteur.origin` est rempli par Chrome depuis Chrome 80 et vaut la chaîne
 * `"null"` pour une origine opaque, qui ne correspondra donc à rien. En son
 * absence, on retombe sur `expediteur.url`, l'URL du cadre. Dans les deux cas la
 * valeur passe par `origineDeLOnglet`, qui exige https et canonise — de sorte que
 * la comparaison au registre porte sur deux chaînes calculées de la même façon.
 *
 * Aucun champ du message n'entre dans ce calcul, et c'est tout l'intérêt.
 */
function origineDeLExpediteur(expediteur) {
  const annoncee = expediteur?.origin;
  const examen = origineDeLOnglet(
    typeof annoncee === "string" && annoncee.length > 0 ? annoncee : expediteur?.url,
  );
  return examen.remplissable ? examen.origine : null;
}

/**
 * Texte d'un refus venu de la page.
 *
 * Le cas du cadre tiers nomme l'origine réelle, comme docs/design.md §6.2 point 4
 * l'exige : l'utilisateur doit apprendre **qui** réclame ses identifiants.
 */
function texteDuRefusDePage(refus) {
  if (refus.code === ECHECS.cadreTiers && typeof refus.origineReelle === "string") {
    return `${texteEchec(ECHECS.cadreTiers)} L'origine qui réclame ces identifiants est ${refus.origineReelle}.`;
  }
  return texteEchec(refus.code ?? ECHECS.aucunChamp);
}

/**
 * Fait poser le code TOTP dans le champ prévu.
 *
 * **Le code suit exactement le chemin du mot de passe, et pour la même raison.**
 * Un code à usage unique est le second facteur : c'est lui, et non la graine, qui
 * sert à se connecter (docs/design.md §6.2 point 6). Le diffuser à tous les
 * cadres d'un onglet serait le même défaut, en plus petit — il n'est donc pas
 * diffusé non plus. Le service worker autorise, le cadre autorisé réclame, et il
 * n'obtient un code que pour l'entrée sur laquelle l'utilisateur a cliqué.
 *
 * **Et cette moitié-ci n'est plus la seule.** Elle contraignait les cadres d'une
 * page, jamais un client qui parlerait au relais à la place de l'extension :
 * `TotpCode` ne portait qu'un identifiant d'entrée, et l'agent rendait un code
 * sans rien vérifier. Il porte maintenant les deux origines, et l'agent applique
 * pour la classe `Browser` le verdict qu'il applique déjà au mot de passe — voir
 * `servirLeSecret`, qui les remplit.
 */
async function poserLeCodeTotp(demande) {
  const origine = origineOuEchec(demande.url);
  if (!origine.ok) return { ok: false, texte: origine.texte };
  return await autoriserPuisRemplir({
    tabId: demande.tabId,
    id: demande.id,
    genre: GENRES.codeUnique,
    origine: origine.examen.origine,
  });
}

/* ------------------------------------------------------------------ *
 * Proposition d'enregistrement
 * ------------------------------------------------------------------ */

/**
 * Répond au script de contenu : faut-il proposer, et quoi ?
 *
 * L'origine vient de `expediteur.url`, l'URL du cadre telle que le navigateur la
 * rapporte. Le script de contenu ne l'envoie pas : il ne pourrait pas être cru
 * sur ce point.
 */
async function evaluerPourLaPage(message, expediteur) {
  const examen = origineDeLOnglet(expediteur?.url);
  if (!examen.remplissable) return { proposer: false };

  const verdict = evaluerSoumission({
    motDePasse: message.motDePasseNonVide ? "x" : "",
    identifiant: message.identifiant,
    remplissageIntact: message.remplissageIntact === true,
  });
  if (!verdict.proposer) return { proposer: false };

  const statut = await demander(REQUETES.statut, {});
  if (!statut.ok) return { proposer: false };

  // Coffre verrouillé : on propose quand même, mais la décision création /
  // mise à jour ne peut pas être prise sans voir les entrées. Elle sera reprise
  // à l'écriture, sur une vue fraîche et déverrouillée — ce qui évite le doublon
  // que docs/design.md §6.5 interdit.
  if (statut.trame.state !== ETATS.deverrouille) {
    return {
      proposer: true,
      action: ACTIONS.creation,
      idExistant: null,
      homonymesMultiples: false,
      verrouille: true,
    };
  }

  const entrees = await demander(REQUETES.listerEntrees, ARGS_LISTE);
  if (!entrees.ok) return { proposer: false };

  const { exactes } = classerEntrees(examen.origine, entrees.trame.entries ?? []);
  const decision = decisionEnregistrement({
    identifiant: message.identifiant,
    entreesDeLOrigine: exactes,
  });

  return { proposer: true, ...decision, verrouille: false };
}

/**
 * Écrit dans le coffre, sur clic explicite et jamais autrement.
 *
 * La décision création / mise à jour est **reprise ici**, sur les entrées telles
 * qu'elles sont au moment de l'écriture. Se fier à la décision calculée au
 * moment de l'invite laisserait une fenêtre pendant laquelle un enregistrement
 * fait ailleurs produirait le doublon que docs/design.md §6.5 interdit.
 */
async function enregistrer(message, expediteur) {
  const examen = origineDeLOnglet(expediteur?.url);
  if (!examen.remplissable) {
    return { ok: false, texte: texteMotif(examen.motif) };
  }

  const motDePasse = typeof message.motDePasse === "string" ? message.motDePasse : "";
  if (motDePasse.trim().length === 0) {
    return { ok: false, texte: "Aucun mot de passe à enregistrer." };
  }

  const statut = await demander(REQUETES.statut, {});
  if (!statut.ok) return { ok: false, texte: texteEchec(statut.code) };

  if (statut.trame.state !== ETATS.deverrouille) {
    const ouverture = await demander(REQUETES.fenetreDeverrouillage, {});
    return {
      ok: false,
      texte: ouverture.ok
        ? "Coffre verrouillé. SidVault a été prié d'ouvrir sa fenêtre de déverrouillage ; réessayez ensuite."
        : texteEchec(ouverture.code),
    };
  }

  const entrees = await demander(REQUETES.listerEntrees, ARGS_LISTE);
  if (!entrees.ok) return { ok: false, texte: texteEchec(entrees.code) };

  const { exactes } = classerEntrees(examen.origine, entrees.trame.entries ?? []);
  const decision = decisionEnregistrement({
    identifiant: message.identifiant,
    entreesDeLOrigine: exactes,
  });

  const identifiant = typeof message.identifiant === "string" ? message.identifiant.trim() : "";

  /*
   * **L'extension ne modifie pas une entrée existante, et ce refus protège des
   * données.**
   *
   * `UpdateEntry` n'est pas une mise à jour partielle : `sidvault_agent::actor`
   * reconstruit l'entrée entière depuis le `EntryDraft` reçu, corps secret
   * compris (`handle_upsert`). Envoyer `secret: { password, note: null, totp:
   * null }` écraserait donc la note **et la graine TOTP** de l'entrée.
   *
   * Et l'extension ne peut pas les préserver en les renvoyant : ce sont des
   * secrets, `RevealSecret` est refusé à la classe `Browser`, et `EntrySummary`
   * ne porte même pas de quoi savoir si une note existe — seul `has_totp` est
   * exposé. Une mise à jour depuis le navigateur détruirait donc silencieusement
   * ce qu'elle ne sait pas lire.
   *
   * Entre créer le doublon que docs/design.md §6.5 interdit et détruire une
   * graine TOTP, il y a un troisième choix : ne rien écrire, le dire, et renvoyer
   * vers une surface qui en a le droit. C'est celui-ci. Ce qu'il faudrait pour
   * faire mieux est nommé dans docs/extension.md §12 : un message de mise à jour
   * du seul mot de passe, ou une sémantique de mise à jour partielle.
   */
  if (decision.action === ACTIONS.miseAJour) {
    return {
      ok: false,
      action: decision.action,
      texte:
        "Une entrée existe déjà pour cette origine avec cet identifiant. SidVault ne la " +
        "modifie pas depuis le navigateur : l'extension n'a pas le droit de lire la note " +
        "ni la graine TOTP de l'entrée, et les réécrire à vide les détruirait. Changez ce " +
        "mot de passe dans la fenêtre SidVault.",
    };
  }

  // Forme exacte de `sidvault_proto::message::EntryDraft`, champ par champ,
  // corps secret imbriqué compris. Une forme approchée passerait le relais et
  // échouerait au décodage CBOR de l'agent.
  const ecriture = await demander(REQUETES.creerEntree, {
    id: null,
    kind: "Login",
    title: examen.hote ?? "Nouvelle entrée",
    username: identifiant.length > 0 ? identifiant : null,
    urls: [examen.origine],
    folder: null,
    tags: [],
    secret: { password: motDePasse, note: null, totp: null },
  });
  if (!ecriture.ok) return { ok: false, texte: texteEchec(ecriture.code) };

  return { ok: true, action: decision.action, texte: "Entrée créée." };
}

/* ------------------------------------------------------------------ *
 * Routage
 * ------------------------------------------------------------------ */

/**
 * Sujets qu'un script de contenu a le droit d'employer.
 *
 * `reclamerSecret` en fait partie, et c'est le seul sujet de cette liste qui
 * puisse faire sortir un secret. Ce n'est pas cette liste qui l'autorise : elle
 * dit seulement qu'un cadre a le droit de **poser la question**. Ce qui décide de
 * la réponse est le registre d'autorisations, et lui ne regarde que ce que le
 * navigateur dit de l'expéditeur.
 */
const SUJETS_DE_PAGE = new Set(["evaluerSoumission", "enregistrer", SUJET_RECLAMATION]);

/** Préfixe des URLs de cette extension, calculé une fois. */
const PREFIXE_EXTENSION = chrome.runtime.getURL("");

/**
 * Ce message vient-il d'une surface de l'extension, ou d'un script de contenu ?
 *
 * La distinction se fait sur `expediteur.url`, que le navigateur remplit et
 * qu'aucun expéditeur ne choisit. **Pas sur la présence de `expediteur.tab`** :
 * une page de l'extension ouverte dans un onglet en porte un, et une première
 * rédaction de ce test lui refusait pour cette raison tous les sujets de la
 * fenêtre — défaut trouvé en pilotant l'extension dans un vrai navigateur, que
 * la fenêtre attachée à l'icône ne montrait pas.
 */
function vientDeLaFenetre(expediteur) {
  return typeof expediteur?.url === "string" && expediteur.url.startsWith(PREFIXE_EXTENSION);
}

async function router(message, expediteur) {
  if (!vientDeLaFenetre(expediteur) && !SUJETS_DE_PAGE.has(message.sujet)) {
    // Une page ne demande ni l'état du coffre, ni un remplissage, ni l'ouverture
    // d'une fenêtre. Ces sujets n'ont qu'une seule source légitime : la fenêtre
    // de l'extension, c'est-à-dire un geste de l'utilisateur.
    return { ok: false, texte: texteEchec(ECHECS.messageInconnu) };
  }

  switch (message.sujet) {
    case "etat":
      return etatComplet(message);

    case "remplir":
      return remplir(message);

    case "codeTotp":
      return poserLeCodeTotp(message);

    case "demanderDeverrouillage": {
      const reponse = await demander(REQUETES.fenetreDeverrouillage, {});
      return reponse.ok
        ? { ok: true, texte: "SidVault a été prié d'ouvrir sa fenêtre de déverrouillage." }
        : { ok: false, texte: texteEchec(reponse.code) };
    }

    case "ouvrirFenetreBureau": {
      const reponse = await demander(REQUETES.fenetreBureau, {});
      return reponse.ok
        ? { ok: true, texte: "SidVault a été prié d'ouvrir sa fenêtre de bureau." }
        : { ok: false, texte: texteEchec(reponse.code) };
    }

    case "basculerMaquette":
      maquetteDemandee = message.actif === true;
      transportActif();
      return { ok: true, maquette: maquetteDemandee };

    case SUJET_RECLAMATION:
      return servirLeSecret(message, expediteur);

    case "evaluerSoumission":
      return evaluerPourLaPage(message, expediteur);

    case "enregistrer":
      return enregistrer(message, expediteur);

    default:
      return { ok: false, texte: texteEchec(ECHECS.messageInconnu) };
  }
}

chrome.runtime.onMessage.addListener((message, expediteur, repondre) => {
  if (!message || typeof message.sujet !== "string") return undefined;
  router(message, expediteur).then(repondre, () => {
    // Aucun détail : une exception peut avoir capturé une valeur en chemin, et
    // son texte n'a rien à faire dans une réponse ni dans une console.
    repondre({ ok: false, texte: texteEchec(ECHECS.reponseIllisible) });
  });
  return true;
});
