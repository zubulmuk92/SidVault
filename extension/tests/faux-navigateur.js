/*
 * Un faux navigateur, assez réel pour que le remplissage s'y joue en entier.
 *
 * **Pourquoi ce fichier existe.** Le renversement du sens de circulation du
 * secret — le cadre réclame, le service worker répond — ne se vérifie pas en
 * regardant une seule pièce. Il faut le service worker, le script de contenu, et
 * le routage de messages entre les deux, y compris sa règle la plus importante :
 * une réponse ne va qu'à l'expéditeur, un envoi sans `frameId` va à tout le
 * monde. Ce fichier fournit ce routage, et **fait exécuter les vrais fichiers** :
 * `src/arriere-plan/service.js` est importé tel quel, `src/contenu/contenu.js` et
 * `src/contenu/modele-champs.js` sont exécutés tels quels dans un contexte par
 * cadre. Rien n'est réécrit pour le test.
 *
 * Ce qu'il imite fidèlement, parce que les conclusions en dépendent :
 *
 *  - `chrome.tabs.sendMessage(tabId, message, { frameId })` ne touche que ce
 *    cadre ; **sans** `frameId`, il touche tous les cadres de l'onglet ;
 *  - la promesse rendue résout sur la **première** réponse reçue, et rejette si
 *    aucun destinataire ne répond — c'est ce qui donne son sens au silence des
 *    cadres non concernés ;
 *  - un écouteur qui rend `true` garde le canal ouvert et peut répondre plus
 *    tard, ce dont dépend tout le chemin de réclamation ;
 *  - `expediteur` est rempli par le navigateur : `tab.id`, `frameId`, `url`,
 *    `origin`. Aucun cadre ne choisit ce qu'il contient.
 *
 * Ce qu'il n'imite pas, et qui est dit plutôt que caché : le DOM y est réduit à
 * ce que `modele-champs.js` lit d'un champ, il n'y a ni mise en page ni cascade,
 * `HTMLInputElement.prototype` n'a pas de mutateur `value` (le remplissage passe
 * donc par l'affectation de repli), et une racine fantôme n'y est pas simulée. Ce
 * qui se vérifie ici est le **protocole**, pas le rendu ; le rendu se vérifie en
 * pilotant un vrai navigateur, et docs/extension.md §11 dit lequel des deux prouve
 * quoi.
 */

import { readFileSync } from "node:fs";
import vm from "node:vm";

const SOURCE_MODELE = readFileSync(new URL("../src/contenu/modele-champs.js", import.meta.url), "utf8");
const SOURCE_CONTENU = readFileSync(new URL("../src/contenu/contenu.js", import.meta.url), "utf8");

/** URL de la fenêtre de l'extension, telle que le navigateur la rapporterait. */
const PREFIXE_EXTENSION = "chrome-extension://fauxfauxfauxfauxfauxfauxfauxfaux/";

/** Compteur d'imports : chaque test veut un service worker neuf. */
let generation = 0;

/** Attend le prochain tour de boucle. */
const souffler = () => new Promise((r) => setTimeout(r, 0));

/* ------------------------------------------------------------------ *
 * DOM minimal
 * ------------------------------------------------------------------ */

function creerChamp(attributs, document, formulaire) {
  const attrs = { type: "text", ...attributs };
  const champ = {
    tagName: "INPUT",
    type: attrs.type,
    value: "",
    disabled: false,
    readOnly: false,
    focalise: false,
    form: formulaire,
    ownerDocument: document,
    shadowRoot: null,
    getAttribute: (nom) => (Object.hasOwn(attrs, nom) ? String(attrs[nom]) : null),
    hasAttribute: (nom) => Object.hasOwn(attrs, nom),
    getRootNode: () => document,
    closest: () => null,
    getBoundingClientRect: () => ({ width: 220, height: 26 }),
    focus() {
      champ.focalise = true;
    },
    dispatchEvent(evenement) {
      document.declencher(evenement.type ?? "", champ);
      return true;
    },
  };
  return champ;
}

function creerDocument(champsVoulus) {
  const ecouteurs = new Map();
  const formulaire = { getAttribute: (nom) => (nom === "id" ? "formulaire-essai" : null) };

  const document = {
    forms: [formulaire],
    defaultView: null,
    body: { append() {} },
    documentElement: { append() {} },
    addEventListener(type, rappel) {
      if (!ecouteurs.has(type)) ecouteurs.set(type, []);
      ecouteurs.get(type).push(rappel);
    },
    declencher(type, cible) {
      for (const rappel of ecouteurs.get(type) ?? []) rappel({ type, target: cible });
    },
    createElement() {
      // L'invite d'enregistrement n'est pas l'objet de ces tests ; ce nœud existe
      // pour que rien ne lève si un chemin y passe.
      const noeud = {
        style: { setProperty() {} },
        textContent: "",
        hidden: false,
        append() {},
        addEventListener() {},
        setAttribute() {},
        attachShadow: () => ({ append() {} }),
      };
      return noeud;
    },
    querySelectorAll: () => document.champs,
  };

  document.champs = (champsVoulus ?? []).map((a) => creerChamp(a, document, formulaire));
  return document;
}

function creerFenetre(document, origine, origineDuSommet) {
  const fenetre = {
    matchMedia: () => ({ matches: false }),
    addEventListener() {},
    getComputedStyle: () => ({ visibility: "visible", display: "block", opacity: "1" }),
    location: { origin: origine },
  };
  document.defaultView = fenetre;

  if (origineDuSommet === origine) {
    fenetre.top = fenetre;
  } else {
    // Cadre d'origine tierce : le navigateur refuse l'accès au document de
    // premier niveau, et `memeOrigineQueLeSommet` doit voir ce refus.
    fenetre.top = {
      get location() {
        throw new Error("accès refusé entre origines différentes");
      },
    };
  }
  return fenetre;
}

/* ------------------------------------------------------------------ *
 * Le faux navigateur
 * ------------------------------------------------------------------ */

/**
 * Crée un faux navigateur et y charge un service worker neuf.
 *
 * @returns {Promise<object>} l'objet de pilotage décrit par ses propres méthodes.
 */
export async function creerFauxNavigateur() {
  /** @type {Array<object>} */
  const cadres = [];
  /** @type {Array<Function>} */
  const ecouteursWorker = [];
  /** Tout ce qui est passé à `chrome.tabs.sendMessage`, sans exception. */
  const versLesCadres = [];
  /** Tout ce qui est arrivé au service worker, et de qui. */
  const versLeWorker = [];

  /** Livre un message aux écouteurs d'un destinataire, à la façon de Chrome. */
  function livrer(ecouteurs, message, expediteur) {
    return new Promise((resoudre, rejeter) => {
      let repondu = false;
      let asynchrone = false;
      const repondre = (valeur) => {
        if (repondu) return;
        repondu = true;
        resoudre(valeur);
      };
      for (const ecouteur of [...ecouteurs]) {
        let verdict;
        try {
          verdict = ecouteur(message, expediteur, repondre);
        } catch {
          continue;
        }
        if (verdict === true) asynchrone = true;
      }
      if (!repondu && !asynchrone) {
        rejeter(new Error("Could not establish connection. Receiving end does not exist."));
      }
    });
  }

  /** Première promesse tenue ; rejette si toutes rejettent. */
  function premiereReponse(promesses) {
    return new Promise((resoudre, rejeter) => {
      let restantes = promesses.length;
      if (restantes === 0) {
        rejeter(new Error("Could not establish connection. Receiving end does not exist."));
        return;
      }
      for (const promesse of promesses) {
        promesse.then(resoudre, () => {
          restantes -= 1;
          if (restantes === 0) rejeter(new Error("The message port closed before a response was received."));
        });
      }
    });
  }

  function expediteurDeCadre(cadre) {
    return {
      id: "faux",
      frameId: cadre.frameId,
      url: `${cadre.origine}/page`,
      origin: cadre.origine,
      tab: { id: cadre.tabId, url: `${cadre.origineDuSommet}/page` },
    };
  }

  async function auWorker(message, expediteur) {
    versLeWorker.push({ expediteur, message: structuredClone(message) });
    return await livrer(ecouteursWorker, message, expediteur);
  }

  globalThis.chrome = {
    runtime: {
      lastError: undefined,
      getURL: (chemin = "") => `${PREFIXE_EXTENSION}${chemin}`,
      onMessage: { addListener: (rappel) => ecouteursWorker.push(rappel) },
      connectNative() {
        // Aucun relais natif ici : le transport réel échoue, comme sur une machine
        // où `sidvault-proxy` n'est pas installé. Les tests passent par la maquette.
        throw new Error("aucun hôte de messagerie natif");
      },
    },
    tabs: {
      async sendMessage(tabId, message, options) {
        versLesCadres.push({ tabId, options: options ?? null, message: structuredClone(message) });
        const cibles = cadres.filter(
          (c) =>
            c.tabId === tabId &&
            (options?.frameId === undefined || options.frameId === c.frameId) &&
            c.ecouteurs.length > 0,
        );
        return await premiereReponse(cibles.map((c) => livrer(c.ecouteurs, message, { id: "faux" })));
      },
    },
  };

  generation += 1;
  await import(`../src/arriere-plan/service.js?generation=${generation}`);

  const navigateur = {
    /** Journal des envois vers les cadres. Lecture seule côté test. */
    versLesCadres,
    /** Journal des messages reçus par le service worker. */
    versLeWorker,

    /**
     * Ajoute un cadre.
     *
     * `script` à `false` donne un cadre où le script de contenu n'est pas
     * injecté : il ne reçoit rien, mais il peut envoyer — c'est ce qu'il faut pour
     * jouer un cadre malveillant. `muet` donne un cadre qui accepte les messages
     * et ne répond jamais, ce qui sert à garder une autorisation vivante le temps
     * de la mettre à l'épreuve.
     */
    ajouterCadre({
      tabId = 1,
      frameId = 0,
      origine = "https://demo.sidvault.invalid",
      origineDuSommet = origine,
      champs = [],
      script = true,
      muet = false,
    }) {
      const cadre = { tabId, frameId, origine, origineDuSommet, ecouteurs: [], document: null };

      if (muet) {
        cadre.ecouteurs.push(() => true);
      } else if (script) {
        const document = creerDocument(champs);
        const fenetre = creerFenetre(document, origine, origineDuSommet);
        cadre.document = document;

        const bac = {
          window: fenetre,
          document,
          location: fenetre.location,
          setTimeout,
          clearTimeout,
          HTMLInputElement: class HTMLInputElement {},
          Event: class Event {
            constructor(type, options = {}) {
              this.type = type;
              Object.assign(this, options);
            }
          },
          chrome: {
            runtime: {
              onMessage: { addListener: (rappel) => cadre.ecouteurs.push(rappel) },
              sendMessage: (message) => auWorker(message, expediteurDeCadre(cadre)),
            },
          },
        };
        const contexte = vm.createContext(bac);
        vm.runInContext(SOURCE_MODELE, contexte, { filename: "modele-champs.js" });
        vm.runInContext(SOURCE_CONTENU, contexte, { filename: "contenu.js" });
      }

      cadres.push(cadre);
      return cadre;
    },

    /** Valeurs des champs d'un cadre, dans l'ordre du document. */
    valeurs(cadre) {
      return (cadre.document?.champs ?? []).map((c) => c.value);
    },

    /** Envoie un message au service worker depuis la fenêtre de l'extension. */
    async fenetre(message) {
      try {
        return await auWorker(message, {
          id: "faux",
          url: `${PREFIXE_EXTENSION}src/fenetre/popup.html`,
        });
      } catch {
        return null;
      }
    },

    /** Envoie un message brut au service worker en se faisant passer pour un cadre. */
    async depuisLeCadre(cadre, message) {
      try {
        return await auWorker(message, expediteurDeCadre(cadre));
      } catch {
        return null;
      }
    },

    /** Allume la maquette et attend que le faux coffre soit déverrouillé. */
    async ouvrirLeCoffre() {
      await this.fenetre({ sujet: "basculerMaquette", actif: true });
      await this.fenetre({ sujet: "demanderDeverrouillage" });
      for (let essai = 0; essai < 200; essai += 1) {
        const etat = await this.fenetre({
          sujet: "etat",
          tabId: 9999,
          url: "https://demo.sidvault.invalid/connexion",
        });
        if (etat?.etat === "Unlocked") return etat;
        await new Promise((r) => setTimeout(r, 20));
      }
      throw new Error("le faux coffre ne s'est pas déverrouillé");
    },

    /** Attend qu'un message de ce sujet ait été envoyé aux cadres, et le rend. */
    async attendreEnvoi(sujet) {
      for (let essai = 0; essai < 500; essai += 1) {
        const trouve = versLesCadres.find((e) => e.message?.sujet === sujet);
        if (trouve !== undefined) return trouve;
        await souffler();
      }
      throw new Error(`aucun envoi de sujet ${sujet}`);
    },

    /** Tout ce qui est passé par `chrome.tabs.sendMessage`, en une seule chaîne. */
    texteDesEnvois() {
      return JSON.stringify(versLesCadres);
    },

    /** Sujets envoyés aux cadres, dans l'ordre. */
    sujetsEnvoyes() {
      return versLesCadres.map((e) => e.message?.sujet);
    },
  };

  return navigateur;
}

/** Mot de passe de l'entrée de démonstration `1111…`, tel que le faux agent le sert. */
export const MOT_DE_PASSE_DEMO = "correct-cheval-batterie-agrafe";

/** Identifiants des entrées de démonstration utiles aux tests. */
export const ENTREES = Object.freeze({
  avecTotp: "11111111111111111111111111111111",
  sansTotp: "22222222222222222222222222222222",
  sousDomaine: "33333333333333333333333333333333",
});

/** Un formulaire de connexion ordinaire, en descripteurs de champs. */
export function champsDeConnexion() {
  return [
    { type: "text", nom: "username", autocomplete: "username" },
    { type: "password", nom: "password", autocomplete: "current-password" },
  ];
}

/**
 * Un formulaire de connexion portant en plus un champ de code à usage unique.
 *
 * Le champ de code n'est pas seul, et ce n'est pas un détail de commodité :
 * `choisirCibles` ne retient un groupe que s'il porte un mot de passe ou un
 * identifiant, de sorte qu'un champ de code **seul** ne désigne aucune cible. Ce
 * comportement est antérieur à ce jalon et inchangé ; le mentionner ici évite de
 * croire que le chemin du code est cassé quand c'est la détection qui, à dessein,
 * ne reconnaît pas un formulaire dans un champ isolé.
 */
export function champsAvecCodeUnique() {
  return [
    ...champsDeConnexion(),
    { type: "text", nom: "otp", autocomplete: "one-time-code", maxlength: 6 },
  ];
}
