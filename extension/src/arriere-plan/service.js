/*
 * Service worker. Il fait quatre choses, et rien de plus :
 *
 *  1. il calcule l'origine depuis l'URL que le navigateur rapporte, et jamais
 *     depuis un contenu de page (docs/design.md §6.2 point 3) ;
 *  2. il parle au relais par `transport.js`, la seule couture du projet ;
 *  3. il sert au cadre autorisé, et à lui seul, ce que le relais renvoie ;
 *  4. il garde, brièvement et en mémoire seule, la proposition d'enregistrement
 *     que la page qui l'a produite n'a pas eu le temps d'afficher.
 *
 * **Faire transiter, pas retenir.** Un mot de passe reçu pour un remplissage
 * traverse `servirLeSecret()` dans une variable locale, repart comme réponse à la
 * demande du cadre, et disparaît avec la portée de la fonction. Aucune variable
 * de module ne le garde, aucun cache ne l'indexe, rien ne le journalise. Aucun
 * `console.log` de ce fichier ne reçoit d'objet venant du relais ou de la page :
 * une trace de pile qui porte un mot de passe est une fuite, et la console se
 * lit.
 *
 * **La quatrième chose est la seule exception, et elle va dans l'autre sens.** Un
 * mot de passe *saisi* n'est pas encore dans le coffre ; l'oublier avant que son
 * propriétaire ait pu répondre à l'invite, c'est ne pas offrir la fonction. Il est
 * donc retenu — en mémoire, une proposition par onglet, quatre-vingt-dix secondes,
 * jamais sur le disque — et tout ce qui borne ce fait est dans `propositions.js`.
 * Un mot de passe *rempli* vient du coffre et n'est, lui, jamais retenu : la
 * distinction est la même que celle du script de contenu, et elle est nette.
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
  SUJETS_DE_PROPOSITION,
  SUJETS_DE_REMPLISSAGE_RAPIDE,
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
import { creerJournalDesPropositions } from "./propositions.js";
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
    // Un seul abonnement par instance de transport : la pastille d'état
    // écoute ce que l'agent pousse déjà, elle ne sonde rien de plus.
    transport.surEvenement((trame) => {
      if (trame?.event === "StateChanged") mettreAJourBadgeVerrouillage(trame.state);
    });
  }
  return transport;
}

/**
 * Pastille globale disant si le coffre est déverrouillé, à l'instant présent
 * — et rien d'autre.
 *
 * **Pourquoi une pastille globale, et pas un compte par onglet.** Un badge
 * qui compterait les entrées correspondant à l'onglet actif exigerait
 * d'interroger l'agent à chaque changement d'onglet ou de page — exactement
 * ce que `majBadge`/`ajusterLEcouteDesOnglets` évitent délibérément pour la
 * proposition d'enregistrement (voir leur documentation), pour ne pas
 * réveiller le service worker en permanence. Celle-ci ne coûte rien de plus :
 * elle ne réagit qu'aux événements que l'agent pousse déjà sur une connexion
 * qui, si elle est ouverte, l'est pour une autre raison.
 *
 * **Pourquoi seulement « déverrouillé », jamais « verrouillé ».** Verrouillé
 * est l'état de repos : ne rien montrer alors est cohérent avec le reste de
 * l'extension, qui ne signale que ce qui est actionnable. Un point plein
 * quand le coffre est ouvert rappelle qu'il l'est encore, sans laisser un
 * indicateur affiché en permanence.
 *
 * Sans `tabId` : c'est l'apparence par défaut de l'icône. `majBadge`, posé
 * avec un `tabId`, continue de primer sur l'onglet qui porte une proposition
 * d'enregistrement en attente — les deux pastilles ne se disputent donc rien.
 */
function mettreAJourBadgeVerrouillage(state) {
  const deverrouille = state === ETATS.deverrouille;
  try {
    sansSuite(chrome.action.setBadgeText({ text: deverrouille ? "●" : "" }));
    if (deverrouille) sansSuite(chrome.action.setBadgeBackgroundColor({ color: "#5fb8a3" }));
  } catch {
    // Ce n'est qu'un indicateur passif ; son absence ne prive de rien.
  }
}

/*
 * **La pastille est effacée au démarrage du module, avant tout événement.**
 *
 * Le texte de badge vit dans le navigateur, pas dans ce module : il survit à
 * l'arrêt du service worker que Manifest V3 provoque à la moindre inactivité.
 * L'abonnement ci-dessus meurt avec le module, lui. Si l'agent verrouille
 * pendant cet arrêt, le `StateChanged` n'atteint personne et le « ● » reste
 * affiché : la pastille annonce alors un coffre ouvert qui est fermé, soit le
 * mauvais sens de l'erreur pour un indicateur dont la raison d'être est de
 * montrer que SidVault tient encore quelque chose.
 *
 * Ce qui la repose : le `Status` que ce fichier demande déjà — à l'ouverture de
 * la fenêtre (`etatComplet`) et à celle de la bulle de remplissage rapide
 * (`candidatsRemplissageRapide`). **Aucun sondage périodique et aucun écouteur
 * d'onglet** ne sont ajoutés pour elle : la règle de ce fichier, qui vaut pour
 * la proposition d'enregistrement (voir `ajusterLEcouteDesOnglets`), vaut aussi
 * ici. Entre deux `Status`, ne rien afficher est le pire qui puisse arriver.
 */
mettreAJourBadgeVerrouillage(null);

/**
 * Champs de `ListEntries`, tels que `sidvault_proto::message::ListArgs` les
 * définit — et **aucun de plus**.
 *
 * ~~Il n'y a délibérément pas de champ d'origine : le message n'en a pas, et
 * en inventer un que le relais devrait ignorer serait un faux contrat.
 * Conséquence assumée et documentée en docs/extension.md §3 : l'agent
 * renvoie les métadonnées de tout le coffre, et le tri par origine a lieu
 * dans l'extension. Un champ `origin` côté agent réduirait ce que la classe
 * la moins fiable du système reçoit, et c'est demandé là-bas plutôt que
 * simulé ici.~~ **Fait** : `ListArgs` porte maintenant `origin`
 * (`crates/sidvault-proto/src/message.rs`), et c'est l'agent qui filtre
 * (`crates/sidvault-agent/src/actor.rs::handle_list_entries`,
 * `crates/sidvault-agent/src/origin.rs::est_voisine`), avant que la classe
 * `Browser` ne voie quoi que ce soit — voir `docs/extension.md` §12. Ce
 * n'était plus une constante figée que ce changement pouvait laisser telle
 * quelle : l'origine varie par onglet, donc `ARGS_LISTE` devient une fonction
 * qui la reçoit.
 *
 * `origine` peut être `null` — page non remplissable, origine indisponible —
 * auquel cas la chaîne vide part sur le fil, ce que `ListArgs::origin`
 * interprète comme « non déclarée » : l'agent rend alors tout le coffre,
 * exactement le comportement d'avant ce champ. `classerEntrees` continue par
 * ailleurs de trier ce que l'agent renvoie, ce qui reste correct que l'agent
 * ait déjà filtré ou non — voir la note dans son en-tête.
 */
function argsListe(origine) {
  return {
    folder: null,
    tag: null,
    search: null,
    origin: typeof origine === "string" ? origine : "",
  };
}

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
 * Quatre sujets sortent d'ici vers un cadre, et aucun ne porte de secret :
 * `sonder`, `diagnostic`, `autoriserRemplissage`, `propositionEnAttente`. Ce n'est
 * pas une promesse de commentaire : `messagePourCadre` est le seul constructeur de
 * ces messages, il ne connaît que ces quatre sujets, et ses gabarits n'ont aucun
 * champ où un secret entrerait — celui de `propositionEnAttente` n'a même aucun
 * champ du tout (`vers-la-page.js`).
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
  // Une occasion de remettre la pastille d'accord avec le coffre, sans rien
  // demander de plus à l'agent : ce `Status` vient d'être obtenu.
  mettreAJourBadgeVerrouillage(etat);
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

  const entrees = await demander(REQUETES.listerEntrees, argsListe(examen.origine));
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
      if (genre === GENRES.identifiant) suivreLesEtapes(tabId, origine, id, rapport.mode);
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

/*
 * Le compte choisi à la première étape d'une connexion en deux étapes.
 *
 * À l'étape de l'identifiant, l'utilisateur choisit un compte ; à celle du mot
 * de passe, la bulle relistait tous les comptes du site, et avec deux comptes
 * sur le même site il fallait rechoisir, au risque de prendre l'autre. Ce
 * relevé met ce compte en tête à l'étape suivante, et rien de plus : il ne
 * remplit rien de lui-même, un clic reste exigé (docs/design.md §6.3).
 *
 * Les bornes :
 *  - **l'identifiant de l'entrée seulement**, jamais un secret ni même un nom
 *    d'utilisateur : c'est déjà ce que la bulle reçoit ;
 *  - **en mémoire**, comme les propositions (`propositions.js`) : un service
 *    worker arrêté l'a perdu, et la bulle retombe sur la liste ordinaire ;
 *  - **même onglet et même origine exactement** : un choix fait sur un site
 *    ne trie pas la liste d'un autre, ni d'un autre onglet ;
 *  - **cinq minutes au plus**, fixées au choix et jamais repoussées, et
 *    effacé dès que l'étape du mot de passe a été remplie ;
 *  - **une valeur par onglet** : un nouveau choix remplace l'ancien.
 */
const VIE_ETAPE_MS = 5 * 60 * 1000;
const MODE_DEUX_ETAPES = "deux-etapes";
const MODE_MOT_DE_PASSE_SEUL = "mot-de-passe-seul";
/** @type {Map<number, {origine: string, id: string, echeance: number}>} */
const etapes = new Map();

function memoriserEtape(tabId, origine, id) {
  const maintenant = Date.now();
  for (const [onglet, etape] of etapes) {
    if (etape.echeance <= maintenant) etapes.delete(onglet);
  }
  etapes.set(tabId, { origine, id, echeance: maintenant + VIE_ETAPE_MS });
}

/** L'entrée choisie à l'étape précédente sur cet onglet et cette origine, ou `null`. */
function etapePrecedente(tabId, origine) {
  const etape = etapes.get(tabId);
  if (etape === undefined || etape.origine !== origine || etape.echeance <= Date.now()) {
    return null;
  }
  return etape.id;
}

/** Tient le relevé à jour après un remplissage d'identifiant réussi. */
function suivreLesEtapes(tabId, origine, id, mode) {
  if (mode === MODE_DEUX_ETAPES) memoriserEtape(tabId, origine, id);
  else if (mode === MODE_MOT_DE_PASSE_SEUL) etapes.delete(tabId);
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
 * De quoi peupler la bulle de remplissage rapide (`SUJETS_DE_REMPLISSAGE_RAPIDE.candidats`) :
 * l'état du coffre, et les entrées qui correspondent à l'origine du cadre qui
 * a cliqué l'icône. Cette origine vient de `expediteur` — jamais du message
 * — exactement comme `servirLeSecret` : une page ne peut pas prétendre
 * réclamer pour une origine qui n'est pas la sienne.
 *
 * **Ne rend jamais d'erreur.** Un agent injoignable, un coffre verrouillé,
 * ou une origine non remplissable sont des états que la bulle doit afficher,
 * pas des pannes de cette commande — même raisonnement que `etat_agent` côté
 * `sidvault-ui`.
 *
 * **Chaque état sans entrées porte son `texte`.** Sans lui, la bulle affichait
 * « Agent SidVault injoignable » pour trois causes distinctes — origine non
 * remplissable, agent muet, coffre qui refuse la requête — et un dépannage
 * partait donc chercher un agent qui allait très bien. Nommer la cause est la
 * même exigence que celle de `crates/sidvault-ui/src/diagnostic.rs` : un
 * verdict vague se paie en temps perdu.
 */
async function candidatsRemplissageRapide(expediteur) {
  const origine = origineDeLExpediteur(expediteur);
  if (origine === null) {
    return {
      ok: true,
      etat: null,
      entrees: [],
      texte: texteEchec(ECHECS.origineNonRemplissable),
    };
  }

  const statut = await demander(REQUETES.statut, {});
  if (!statut.ok) {
    return { ok: true, etat: null, entrees: [], texte: texteEchec(statut.code) };
  }

  const etat = statut.trame.state;
  // Même occasion que dans `etatComplet`, et le second des deux seuls endroits
  // où la pastille se remet d'accord avec le coffre.
  mettreAJourBadgeVerrouillage(etat);
  if (etat !== ETATS.deverrouille) return { ok: true, etat, entrees: [] };

  const entrees = await demander(REQUETES.listerEntrees, argsListe(origine));
  if (!entrees.ok) return { ok: true, etat, entrees: [] };

  const classees = classerEntrees(origine, entrees.trame.entries ?? []);
  const precedente = etapePrecedente(expediteur?.tab?.id, origine);
  const visibles = [...classees.exactes, ...classees.voisines].map((e) => ({
    id: e.id,
    title: e.title,
    username: e.username ?? "",
    ...(e.id === precedente ? { suite: true } : {}),
  }));
  // Le compte de l'étape précédente en tête ; l'ordre des autres est inchangé.
  visibles.sort((a, b) => Number(b.suite === true) - Number(a.suite === true));
  return { ok: true, etat, entrees: visibles };
}

/**
 * Réveille la fenêtre de déverrouillage de l'agent, sur demande d'une page —
 * le même message que le popup envoie déjà avec « demanderDeverrouillage »,
 * juste un second déclencheur pour lui.
 */
async function deverrouillerDepuisPage() {
  const reponse = await demander(REQUETES.fenetreDeverrouillage, {});
  return reponse.ok ? { ok: true } : { ok: false, texte: texteEchec(reponse.code) };
}

/**
 * Remplit depuis un choix fait dans la bulle de remplissage rapide.
 *
 * **N'ajoute aucun mécanisme.** `autoriserPuisRemplir` est la fonction que
 * [`remplir`] appelle déjà pour le popup ; celle-ci ne fait que lui fournir
 * la même chose depuis une source différente — `tabId` et l'origine viennent
 * du navigateur (`expediteur`), jamais du message, contrairement au popup qui
 * les tient de `chrome.tabs.query`. Le chemin du secret ne change pas d'un
 * octet : diffusion à tous les cadres de l'onglet, réclamation par le seul
 * cadre capable et autorisé, exactement comme avant.
 *
 * **L'origine de l'expéditeur ne peut valoir origine de premier niveau que
 * parce que le routage a déjà exigé `frameId === 0`** (voir
 * `SUJETS_DU_CADRE_PRINCIPAL`). Sans cette exigence, ce qui part vers l'agent
 * est l'origine du cadre annoncée comme celle de l'onglet : dans une iframe
 * tierce, `origin` et `top_origin` seraient égales, et le refus
 * `ThirdPartyFrame` que docs/design.md §6.2 point 4 impose ne se déclencherait
 * jamais. Les deux valeurs viennent du navigateur, mais dire *de quel* cadre
 * elles viennent est le contrôle, pas leur provenance.
 */
async function remplirDepuisPage(message, expediteur) {
  const tabId = expediteur?.tab?.id;
  const origine = origineDeLExpediteur(expediteur);
  if (tabId === undefined || origine === null) {
    return { ok: false, texte: texteEchec(ECHECS.origineNonRemplissable) };
  }
  return await autoriserPuisRemplir({
    tabId,
    id: message.id,
    genre: GENRES.identifiant,
    origine,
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

/**
 * Rend le code à usage unique d'une entrée **à la fenêtre de l'extension**, pour
 * qu'elle l'affiche avec son compte à rebours.
 *
 * C'est le seul chemin par lequel une valeur venue du coffre atteint la fenêtre,
 * et il est borné comme `poserLeCodeTotp` :
 *  - le sujet n'est accepté que de la fenêtre (`router` refuse tout sujet hors
 *    `SUJETS_DE_PAGE` venu d'une page), jamais d'un cadre ;
 *  - l'origine est celle de l'onglet actif, lue par la fenêtre dans
 *    `chrome.tabs` au moment où l'utilisateur l'a ouverte, et l'agent applique
 *    au code le même verdict d'origine qu'au mot de passe : une entrée d'un
 *    autre site est refusée ;
 *  - c'est un code, pas une graine ni un mot de passe. `TotpCode` est ouvert à
 *    `Browser` précisément pour sa valeur d'usage (policy.rs), et un code
 *    affiché expire en trente secondes.
 */
async function lireLeCodeTotp(demande) {
  const origine = origineOuEchec(demande.url);
  if (!origine.ok) return { ok: false, texte: origine.texte };
  const reponse = await demander(REQUETES.codeTotp, {
    id: demande.id,
    origin: origine.examen.origine,
    top_origin: origine.examen.origine,
  });
  if (!reponse.ok) return { ok: false, texte: texteEchec(reponse.code) };
  return {
    ok: true,
    code: String(reponse.trame.code ?? ""),
    secondes: reponse.trame.seconds_remaining ?? null,
  };
}

/* ------------------------------------------------------------------ *
 * Proposition d'enregistrement
 * ------------------------------------------------------------------ */

/**
 * Propositions en attente, une par onglet au plus.
 *
 * **La variable de module qui porte un mot de passe en clair**, et la seule. Tout
 * ce qui la borne est dans `propositions.js` : une seule proposition par onglet,
 * quatre-vingt-dix secondes, effacée dès qu'elle a servi, dès que l'utilisateur
 * refuse, dès que l'onglet se ferme, et rien n'est jamais écrit sur le disque.
 *
 * Elle disparaît avec le service worker, et **c'est voulu** : un service worker de
 * Manifest V3 est tué dès qu'il est inactif, l'invite ne revient alors pas, et le
 * propriétaire enregistre son mot de passe à la main. Le rendre résistant à cet
 * arrêt exigerait de poser le mot de passe sur le disque.
 */
const propositions = creerJournalDesPropositions();

/**
 * Reçoit la saisie que le script de contenu confie **pendant** l'événement de
 * soumission.
 *
 * C'est la correction du défaut : le script de contenu n'a pas le temps d'afficher
 * quoi que ce soit, puisque la page navigue et qu'il est détruit avec elle. Il
 * confie donc son observation ici, dans la portée de l'événement, et le service
 * worker ramènera l'invite sur la page suivante.
 *
 * **L'origine retenue est celle où la saisie a eu lieu**, prise de `expediteur.url`
 * — l'URL du cadre telle que le navigateur la rapporte, jamais un champ du
 * message, jamais l'URL de la page qui affichera l'invite. Une connexion sur
 * `accounts.exemple.fr` mène très souvent sur `app.exemple.fr` : enregistrer
 * l'entrée pour la seconde produirait une entrée dont l'origine ne correspondra
 * plus jamais, donc un remplissage qui cesse silencieusement de fonctionner, et
 * pire, rattacherait un identifiant à une origine contre laquelle le propriétaire
 * ne s'est jamais authentifié.
 */
async function capturerLaSaisie(message, expediteur) {
  const tabId = expediteur?.tab?.id;
  if (tabId === undefined || tabId === null) return { ok: false };

  const examen = origineDeLOnglet(expediteur?.url);
  if (!examen.remplissable) return { ok: false };

  const verdict = evaluerSoumission({
    motDePasse: message.motDePasse,
    identifiant: message.identifiant,
    remplissageIntact: message.remplissageIntact === true,
  });

  if (!verdict.proposer) {
    // Rien à proposer, donc rien à retenir — et ce qui traînait de cet onglet
    // n'a pas à survivre à ce verdict. C'est notamment le cas quand le
    // formulaire soumis est celui que SidVault vient de remplir.
    propositions.oublier(tabId);
    apresChangement(tabId);
    return { ok: false };
  }

  const range = propositions.deposer({
    tabId,
    origine: examen.origine,
    identifiant: message.identifiant,
    motDePasse: message.motDePasse,
    provisoire: message.provisoire === true,
  });
  if (!range) return { ok: false };

  apresChangement(tabId);
  // Une saisie provisoire — soumission molle présumée — n'est pas présentée : on
  // attend de savoir si le champ de mot de passe a disparu.
  if (message.provisoire !== true) void presenterLaProposition(tabId);
  return { ok: true };
}

/** Promeut une saisie provisoire : la soumission molle en était bien une. */
function confirmerLaSaisie(expediteur) {
  const tabId = expediteur?.tab?.id;
  if (!propositions.confirmer(tabId)) return { ok: false };
  apresChangement(tabId);
  void presenterLaProposition(tabId);
  return { ok: true };
}

/** Reprend une saisie provisoire : rien n'avait été soumis. */
function retirerLaSaisie(expediteur) {
  const tabId = expediteur?.tab?.id;
  const retire = propositions.retirer(tabId);
  if (retire) apresChangement(tabId);
  return { ok: retire };
}

/** Efface la proposition de cet onglet : l'utilisateur a refusé l'invite. */
function abandonnerLaProposition(expediteur) {
  const tabId = expediteur?.tab?.id;
  const oublie = propositions.oublier(tabId);
  apresChangement(tabId);
  return { ok: oublie };
}

/**
 * Sert le contenu d'une proposition au cadre qui le réclame.
 *
 * **Le mot de passe n'en fait pas partie.** L'invite n'a pas besoin de lui : elle
 * nomme une origine, propose un nom d'utilisateur, et le clic fait écrire le
 * service worker depuis sa propre copie. Le mot de passe saisi entre donc dans le
 * service worker et ne repart que vers l'agent — il ne retourne jamais à une page,
 * même à celle qui l'a saisi.
 *
 * Seul le **cadre de premier niveau** est servi. `expediteur.frameId` vient du
 * navigateur, et vaut zéro pour ce cadre-là : une iframe, y compris d'origine
 * tierce, n'apprend donc ni sur quelle origine le propriétaire s'est connecté, ni
 * sous quel nom. C'est aussi le cadre où l'invite doit s'afficher, la page
 * d'arrivée n'ayant aucune raison d'être une iframe.
 */
async function servirLaProposition(expediteur) {
  if (expediteur?.frameId !== 0) return { ok: false };
  const apercu = propositions.apercu(expediteur?.tab?.id);
  if (apercu === null) return { ok: false };

  const decision = await decisionPourLOrigine(apercu.origine, apercu.identifiant);
  if (decision === null) return { ok: false };

  return {
    ok: true,
    origine: apercu.origine,
    identifiant: apercu.identifiant,
    forceMotDePasse: apercu.forceMotDePasse,
    ...decision,
  };
}

/**
 * Création ou entrée déjà connue, pour l'origine de la **saisie**.
 *
 * Rend `null` quand le relais ne répond pas : une invite qui ne pourrait rien
 * enregistrer est pire qu'aucune invite, et la proposition attend alors la page
 * suivante ou son échéance.
 */
async function decisionPourLOrigine(origine, identifiant) {
  const statut = await demander(REQUETES.statut, {});
  if (!statut.ok) return null;

  // Coffre verrouillé : on propose quand même, mais la décision création /
  // entrée connue ne peut pas être prise sans voir les entrées. Elle sera reprise
  // à l'écriture, sur une vue fraîche et déverrouillée — ce qui évite le doublon
  // que docs/design.md §6.5 interdit.
  if (statut.trame.state !== ETATS.deverrouille) {
    return { action: ACTIONS.creation, verrouille: true };
  }

  const entrees = await demander(REQUETES.listerEntrees, argsListe(origine));
  if (!entrees.ok) return null;

  const { exactes } = classerEntrees(origine, entrees.trame.entries ?? []);
  const decision = decisionEnregistrement({ identifiant, entreesDeLOrigine: exactes });
  return { action: decision.action, verrouille: false };
}

/**
 * Réveille l'invite dans le cadre de premier niveau d'un onglet.
 *
 * Le message envoyé ne porte **aucun** champ : il dit qu'une proposition attend,
 * et le cadre réclame ensuite ce qu'il faut pour l'afficher. Il part avec
 * `frameId: 0`, donc aucune iframe ne le voit passer.
 *
 * Un cadre qui n'accuse pas réception — script pas encore injecté, page en cours
 * de navigation, page non https où le script de contenu n'existe pas — n'est pas
 * un échec définitif : `chrome.tabs.onUpdated` rappellera cette fonction au
 * prochain chargement terminé de l'onglet, tant que la proposition vit.
 */
async function presenterLaProposition(tabId) {
  if (propositions.apercu(tabId) === null) return false;
  const accuse = await envoyerAuxCadres(tabId, SUJETS_DE_CADRE.proposition, {}, { frameId: 0 });
  return accuse?.ok === true;
}

/**
 * Signale sur l'icône de l'extension qu'une proposition attend dans cet onglet.
 *
 * Un chiffre, jamais un nom d'origine ni quoi que ce soit d'autre : une pastille
 * se lit par-dessus l'épaule de son propriétaire. Elle existe parce qu'un état
 * retenu par le service worker et invisible est un mauvais état — le propriétaire
 * doit pouvoir constater que SidVault tient encore quelque chose, et la voir
 * disparaître quand ce n'est plus le cas.
 *
 * Elle mène à la proposition : un clic sur l'icône ouvre la fenêtre, qui la
 * présente avec de quoi l'enregistrer ou l'ignorer
 * (`lireLaPropositionPourLaFenetre`). L'invite dans la page, elle, revient au
 * chargement de page suivant, aussi souvent qu'il en faut dans la durée de vie
 * de la proposition, ce qui couvre une connexion qui rebondit sur trois pages.
 *
 * **Elle doit être reposée après chaque navigation, et cela a été trouvé en
 * pilotant.** Chrome remet à zéro l'état par onglet de l'action — pastille, titre,
 * icône — dès que l'onglet change de document. La pastille posée au moment de la
 * saisie disparaissait donc précisément à la navigation que cette fonction sert à
 * signaler : elle était vide sur la page d'arrivée, là où elle a tout son sens.
 * D'où l'appel dans l'écouteur de `chrome.tabs.onUpdated`, à côté de la
 * présentation de l'invite.
 */
function majBadge(tabId) {
  if (tabId === undefined || tabId === null) return;
  const enAttente = propositions.apercu(tabId) !== null;
  try {
    sansSuite(chrome.action.setBadgeText({ tabId, text: enAttente ? "1" : "" }));
    if (enAttente) {
      sansSuite(chrome.action.setBadgeBackgroundColor({ tabId, color: "#0d7a5f" }));
    }
  } catch {
    // L'onglet a pu disparaître entre-temps. Une pastille manquante n'a jamais
    // empêché personne d'enregistrer un mot de passe.
  }
}

/** Ignore le résultat d'une promesse sans laisser traîner un rejet. */
function sansSuite(resultat) {
  if (resultat !== null && typeof resultat?.catch === "function") resultat.catch(() => {});
}

/*
 * Les deux fils qui rattachent une proposition au sort de son onglet.
 *
 * `onUpdated` est ce qui ramène l'invite après la navigation : le service worker
 * n'a aucun moyen de savoir quand la page d'arrivée est prête, et il n'en cherche
 * pas d'autre. **Écouter cet événement ne demande aucune permission** — seule la
 * lecture de `tab.url`, `tab.title` et `tab.favIconUrl` exigerait `tabs`, et
 * aucune n'est lue ici. Le numéro d'onglet suffit, et c'est heureux : l'origine de
 * la page d'arrivée n'a de toute façon rien à faire dans cette décision.
 *
 * `onRemoved` efface ce qui restait. Un onglet fermé n'a plus d'invite à recevoir,
 * et garder son mot de passe en mémoire serait une exposition sans usage.
 *
 * **Les deux ne sont posés que pendant qu'une proposition attend**, et retirés dès
 * qu'il n'y en a plus. Deux raisons, et la seconde vaut mieux que la première :
 *
 *  1. un écouteur posé en permanence réveillerait le service worker à **chaque**
 *    chargement de page de **chaque** onglet, pour lui faire constater qu'il n'a
 *    rien à faire. Ce serait une empreinte permanente au service d'un état qui
 *    n'existe que quelques dizaines de secondes par jour ;
 *  2. Manifest V3 ne ressuscite un service worker arrêté que pour les écouteurs
 *    déclarés **au premier niveau du module**. Posés ainsi, à l'exécution, ils ne
 *    le ressuscitent pas — et c'est exactement ce qu'il faut : un service worker
 *    arrêté a perdu la proposition, et le réveiller pour une invite qu'il ne peut
 *    plus remplir serait absurde. La perte est le bon échec (`propositions.js`).
 */
function surChargementTermine(tabId, infos) {
  if (infos?.status !== "complete") return;
  // La pastille d'abord : Chrome vient de la retirer avec le document précédent.
  majBadge(tabId);
  void presenterLaProposition(tabId);
}

function surFermetureDOnglet(tabId) {
  propositions.oublier(tabId);
  ajusterLEcouteDesOnglets();
}

function ajusterLEcouteDesOnglets() {
  const attend = propositions.taille() > 0;
  for (const [evenement, ecouteur] of [
    [chrome.tabs.onUpdated, surChargementTermine],
    [chrome.tabs.onRemoved, surFermetureDOnglet],
  ]) {
    const pose = evenement.hasListener(ecouteur);
    if (attend && !pose) evenement.addListener(ecouteur);
    else if (!attend && pose) evenement.removeListener(ecouteur);
  }
}

/** Ce qu'il faut faire après tout changement du journal : la pastille, et l'écoute. */
function apresChangement(tabId) {
  majBadge(tabId);
  ajusterLEcouteDesOnglets();
}

/**
 * Écrit dans le coffre, sur clic explicite et jamais autrement.
 *
 * **Rien de ce qui précède n'écrit.** La capture retient, la présentation affiche,
 * la réclamation renseigne l'invite ; seule cette fonction parle d'écriture à
 * l'agent, et elle n'est atteinte que par le clic sur « Enregistrer »
 * (docs/design.md §6.3). Que l'invite reparaisse après une navigation ne change
 * rien à cette règle : elle reparaît en attendant un clic, pas en s'y substituant.
 *
 * **L'origine écrite est celle de la saisie**, tenue par le journal, jamais celle
 * de la page qui affiche l'invite. Le nom d'utilisateur, lui, vient de l'invite :
 * c'est un champ que le propriétaire peut corriger, et c'est le seul.
 *
 * La décision création / entrée connue est **reprise ici**, sur les entrées telles
 * qu'elles sont au moment de l'écriture. Se fier à la décision calculée au
 * moment de l'invite laisserait une fenêtre pendant laquelle un enregistrement
 * fait ailleurs produirait le doublon que docs/design.md §6.5 interdit.
 */
async function enregistrer(message, expediteur) {
  if (expediteur?.frameId !== 0) return { ok: false, texte: texteEchec(ECHECS.messageInconnu) };
  return await ecrireLaProposition(expediteur?.tab?.id, message.identifiant);
}

/*
 * La proposition, depuis la fenêtre de l'extension.
 *
 * L'invite dans la page meurt avec elle : une connexion qui navigue vite, ou une
 * page d'arrivée sans script de contenu, et l'utilisateur ne la voit jamais. La
 * pastille de l'icône signalait qu'une proposition attendait sans offrir de quoi
 * y répondre. Ces trois sujets le permettent depuis la fenêtre.
 *
 * Ils ne sont acceptés que de la fenêtre (`router` refuse tout sujet hors
 * `SUJETS_DE_PAGE` venu d'une page), et l'onglet visé est celui que la fenêtre
 * lit dans `chrome.tabs` à l'ouverture. La fenêtre reçoit exactement ce que
 * reçoit l'invite dans la page, `servirLaProposition` : origine, identifiant,
 * force, décision. **Jamais le mot de passe**, qui ne quitte le service worker
 * que vers l'agent.
 */
async function lireLaPropositionPourLaFenetre(demande) {
  const apercu = propositions.apercu(demande.tabId);
  if (apercu === null) return { ok: false };
  const decision = await decisionPourLOrigine(apercu.origine, apercu.identifiant);
  if (decision === null) return { ok: false };
  return {
    ok: true,
    origine: apercu.origine,
    identifiant: apercu.identifiant,
    forceMotDePasse: apercu.forceMotDePasse,
    ...decision,
  };
}

function abandonnerLaPropositionDeLaFenetre(demande) {
  const oublie = propositions.oublier(demande.tabId);
  apresChangement(demande.tabId);
  return { ok: oublie };
}

/**
 * L'écriture elle-même, commune à l'invite de la page et à la fenêtre : les
 * contrôles d'origine, de coffre et de doublon ne doivent exister qu'une fois.
 */
async function ecrireLaProposition(tabId, identifiantSaisi) {
  const attente = propositions.pourEcriture(tabId);
  if (attente === null) {
    return {
      ok: false,
      texte:
        "Cette proposition n'est plus en attente : elle a expiré, ou le service de " +
        "l'extension a été arrêté entre-temps. Enregistrez ce mot de passe depuis la " +
        "fenêtre SidVault.",
    };
  }

  const examen = origineDeLOnglet(attente.origine);
  if (!examen.remplissable) {
    return { ok: false, texte: texteMotif(examen.motif) };
  }

  const motDePasse = attente.motDePasse;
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

  const entrees = await demander(REQUETES.listerEntrees, argsListe(examen.origine));
  if (!entrees.ok) return { ok: false, texte: texteEchec(entrees.code) };

  // Le nom d'utilisateur vient de l'invite, où le propriétaire a pu le corriger —
  // une connexion en deux étapes laisse souvent le nom sur la page précédente. À
  // défaut, celui qui a été relevé au moment de la saisie.
  const identifiant = (
    typeof identifiantSaisi === "string" ? identifiantSaisi : attente.identifiant
  ).trim();

  const { exactes } = classerEntrees(examen.origine, entrees.trame.entries ?? []);
  const decision = decisionEnregistrement({
    identifiant,
    entreesDeLOrigine: exactes,
  });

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

  // Servie : effacée. Ce mot de passe est dans le coffre, le retenir une seconde
  // de plus n'apporterait rien à personne.
  propositions.oublier(tabId);
  apresChangement(tabId);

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
const SUJETS_DE_PAGE = new Set([
  ...Object.values(SUJETS_DE_PROPOSITION),
  ...Object.values(SUJETS_DE_REMPLISSAGE_RAPIDE),
  SUJET_RECLAMATION,
]);

/**
 * Sujets qui n'ont de sens que dans le **cadre principal** d'un onglet.
 *
 * Les trois sujets du remplissage rapide, et c'est le verrou qui compte pour
 * eux (docs/design.md §6.2 point 4, docs/extension.md §6).
 *
 * **Pourquoi la garde du script de contenu ne suffit pas.** Elle vit dans la
 * page : un cadre qui saute sa propre vérification — script modifié, monde
 * isolé compromis, extension elle-même compromise — parle quand même au service
 * worker. C'est exactement le raisonnement qui fait exister `servirLeSecret` :
 * une demande refusée côté page reste une demande, et la seule barrière qui
 * tienne est celle que le cadre ne peut pas contourner. Ici c'est
 * `expediteur.frameId`, que le navigateur remplit et qui vaut zéro pour le seul
 * cadre dont l'origine est celle de la barre d'adresse.
 *
 * **Ce que sa mise en place ferme.** Le remplissage rapide prenait l'origine du
 * **cadre** et l'annonçait comme origine de premier niveau : dans une iframe
 * d'origine tierce, `FillCredential` partait avec `origin` et `top_origin`
 * égales, donc le refus `ThirdPartyFrame` de l'agent ne se déclenchait jamais.
 * Les deux autres sujets ouvraient la même porte plus discrètement : lister les
 * entrées d'une origine, et faire surgir la fenêtre native de mot de passe
 * maître, depuis une iframe que le propriétaire du coffre n'a pas visée.
 */
const SUJETS_DU_CADRE_PRINCIPAL = new Set(Object.values(SUJETS_DE_REMPLISSAGE_RAPIDE));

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

  if (SUJETS_DU_CADRE_PRINCIPAL.has(message.sujet) && expediteur?.frameId !== 0) {
    // Le refus est le même que pour un sujet inconnu : un cadre imbriqué n'a pas
    // à apprendre qu'il existe une fonction dont il est exclu.
    return { ok: false, texte: texteEchec(ECHECS.messageInconnu) };
  }

  switch (message.sujet) {
    case "etat":
      return etatComplet(message);

    case "remplir":
      return remplir(message);

    case SUJETS_DE_REMPLISSAGE_RAPIDE.candidats:
      return candidatsRemplissageRapide(expediteur);

    case SUJETS_DE_REMPLISSAGE_RAPIDE.deverrouiller:
      return deverrouillerDepuisPage();

    case SUJETS_DE_REMPLISSAGE_RAPIDE.remplir:
      return remplirDepuisPage(message, expediteur);

    case "codeTotp":
      return poserLeCodeTotp(message);

    case "lireCodeTotp":
      return lireLeCodeTotp(message);

    case "propositionFenetre":
      return lireLaPropositionPourLaFenetre(message);

    case "enregistrerPropositionFenetre":
      return ecrireLaProposition(message.tabId, message.identifiant);

    case "abandonnerPropositionFenetre":
      return abandonnerLaPropositionDeLaFenetre(message);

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

    case SUJETS_DE_PROPOSITION.capturer:
      return capturerLaSaisie(message, expediteur);

    case SUJETS_DE_PROPOSITION.confirmer:
      return confirmerLaSaisie(expediteur);

    case SUJETS_DE_PROPOSITION.retirer:
      return retirerLaSaisie(expediteur);

    case SUJETS_DE_PROPOSITION.reclamer:
      return servirLaProposition(expediteur);

    case SUJETS_DE_PROPOSITION.enregistrer:
      return enregistrer(message, expediteur);

    case SUJETS_DE_PROPOSITION.abandonner:
      return abandonnerLaProposition(expediteur);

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
