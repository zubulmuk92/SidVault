/*
 * Service worker. Il fait trois choses, et rien de plus :
 *
 *  1. il calcule l'origine depuis l'URL que le navigateur rapporte, et jamais
 *     depuis un contenu de page (docs/design.md §6.2 point 3) ;
 *  2. il parle au relais par `transport.js`, la seule couture du projet ;
 *  3. il fait transiter ce que le relais renvoie vers le script de contenu.
 *
 * **Faire transiter, pas retenir.** Un mot de passe reçu pour un remplissage
 * traverse `remplir()` dans une variable locale, part vers le script de contenu,
 * et disparaît avec la portée de la fonction. Aucune variable de module ne le
 * garde, aucun cache ne l'indexe, rien ne le journalise. Aucun `console.log` de
 * ce fichier ne reçoit d'objet venant du relais ou de la page : une trace de
 * pile qui porte un mot de passe est une fuite, et la console se lit.
 *
 * L'origine calculée ici est une **entrée non fiable** du point de vue de
 * l'agent, qui la recalcule et décide seul. Ce n'est pas une raison de la
 * calculer approximativement : c'est ce qui évite de proposer à l'utilisateur un
 * remplissage que l'agent refusera.
 */

import {
  ECHECS,
  ETATS,
  REQUETES,
  libelleEtat,
  texteEchec,
  texteEchecRemplissage,
} from "../commun/protocole.js";
import { classerEntrees, origineDeLOnglet, texteMotif } from "../commun/origine.js";
import { ACTIONS, decisionEnregistrement, evaluerSoumission } from "../commun/regles-enregistrement.js";
import { EchecTransport, creerTransportNatif } from "./transport.js";
import { creerTransportFactice } from "./transport-factice.js";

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
 * ------------------------------------------------------------------ */

/** Envoie un message et rend `null` plutôt que de lever. */
async function essayerLeCadre(tabId, message, options) {
  try {
    const reponse = options
      ? await chrome.tabs.sendMessage(tabId, message, options)
      : await chrome.tabs.sendMessage(tabId, message);
    return reponse ?? null;
  } catch {
    // Cadre absent, script non injecté, ou cadre qui a délibérément gardé le
    // silence : les trois sont indistinguables du côté de l'appelant, et aucun
    // n'est une raison d'arrêter la recherche.
    return null;
  }
}

/**
 * Parle au cadre capable d'agir, et à lui seul.
 *
 * Le cadre principal est toujours `frameId: 0`, ce qui évite d'énumérer les
 * cadres et donc la permission `webNavigation`. On l'interroge d'abord ; s'il se
 * tait, on interroge tous les cadres, et seul un cadre autorisé **et** capable
 * répond alors (voir la longue note de `contenu.js` sur pourquoi les autres se
 * taisent). Si personne n'a agi, une passe de diagnostic demande aux cadres
 * d'origine tierce porteurs d'un formulaire de se nommer.
 */
async function parlerALaPage(tabId, message) {
  const principal = await essayerLeCadre(tabId, message, { frameId: 0 });
  if (principal?.ok) return principal;

  const nImporteLequel = await essayerLeCadre(tabId, message);
  if (nImporteLequel?.ok) return nImporteLequel;

  const diagnostic = await essayerLeCadre(tabId, {
    sujet: "diagnostic",
    origineAttendue: message.origineAttendue,
  });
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
  resultat.page = await parlerALaPage(demande.tabId, {
    sujet: "sonder",
    origineAttendue: examen.origine,
  });

  return resultat;
}

/**
 * Remplit un identifiant.
 *
 * Le mot de passe n'existe que dans `charge`, dans cette fonction, le temps d'un
 * `await`. Il n'est retourné à personne : l'appelant reçoit ce qui a été rempli,
 * jamais ce qui a été écrit.
 */
async function remplir(demande) {
  const origine = origineOuEchec(demande.url);
  if (!origine.ok) return { ok: false, texte: origine.texte };
  const sommet = origine.examen.origine;

  /*
   * **On sonde avant de demander, et l'ordre compte.**
   *
   * `FillArgs` porte deux origines : `origin`, celle du cadre qui porte le
   * formulaire, et `top_origin`, celle du document que l'utilisateur lit dans sa
   * barre d'adresse. L'agent refuse dès qu'elles diffèrent — c'est
   * docs/design.md §6.2 point 4 appliqué par le décideur.
   *
   * `top_origin` se calcule ici, depuis l'URL de l'onglet. `origin`, non : il
   * faut la demander au cadre qui va effectivement remplir. D'où ce sondage
   * préalable, qui coûte un aller-retour et évite deux choses : réclamer un mot
   * de passe pour une page qui n'a aucun champ à remplir, et **envoyer deux fois
   * la même valeur en supposant l'égalité** que ce message existe précisément
   * pour faire vérifier ailleurs.
   */
  const sonde = await parlerALaPage(demande.tabId, { sujet: "sonder", origineAttendue: sommet });
  if (!sonde.ok) return { ok: false, texte: texteDuRefusDePage(sonde) };

  const cadre = typeof sonde.origine === "string" ? sonde.origine : "";

  // `sidvault_proto::message::FillArgs` : ces trois champs, sous ces trois noms,
  // et rien d'autre. Il n'existe aucun champ où écrire un verdict pré-calculé,
  // et c'est structurel plutôt que conventionnel.
  const reponse = await demander(REQUETES.remplirIdentifiant, {
    origin: cadre,
    id: demande.id,
    top_origin: sommet,
  });
  if (!reponse.ok) return { ok: false, texte: texteEchecRemplissage(reponse.code) };

  // L'agent répond `Response::Secret(RevealedSecret { field, value, username })`
  // — la même forme que `RevealSecret`, avec `username` renseigné pour ce
  // message-là seulement. `value` porte le mot de passe.
  const charge = {
    id: demande.id,
    identifiant: reponse.trame.username ?? "",
    motDePasse: reponse.trame.value ?? "",
  };

  const pose = await parlerALaPage(demande.tabId, {
    sujet: "remplir",
    origineAttendue: sommet,
    charge,
  });

  if (!pose.ok) return { ok: false, texte: texteDuRefusDePage(pose) };

  return { ok: true, mode: pose.mode, rempli: pose.rempli, aCodeUnique: pose.aCodeUnique === true };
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

/** Demande le code TOTP à l'agent et le pose dans le champ prévu. */
async function poserLeCodeTotp(demande) {
  const origine = origineOuEchec(demande.url);
  if (!origine.ok) return { ok: false, texte: origine.texte };

  const reponse = await demander(REQUETES.codeTotp, { id: demande.id });
  if (!reponse.ok) return { ok: false, texte: texteEchec(reponse.code) };

  const pose = await parlerALaPage(demande.tabId, {
    sujet: "remplirCode",
    origineAttendue: origine.examen.origine,
    code: reponse.trame.code ?? "",
  });
  if (!pose.ok) return { ok: false, texte: texteDuRefusDePage(pose) };
  return { ok: true, secondes: reponse.trame.seconds_remaining ?? null };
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

/** Sujets qu'un script de contenu a le droit d'employer. */
const SUJETS_DE_PAGE = new Set(["evaluerSoumission", "enregistrer"]);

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
