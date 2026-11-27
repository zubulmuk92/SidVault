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
 * Ce qu'il imite aussi, depuis que l'invite d'enregistrement survit à une
 * navigation :
 *
 *  - `chrome.tabs.onUpdated` et `chrome.tabs.onRemoved`, les deux événements par
 *    lesquels le service worker apprend qu'une page est prête et qu'un onglet a
 *    disparu. Aucun ne porte d'URL, exactement comme sans la permission `tabs` ;
 *  - une **navigation** : les cadres de l'onglet disparaissent, un cadre neuf les
 *    remplace — éventuellement sur une autre origine — et le chargement se
 *    termine. C'est la seule façon de vérifier qu'une observation faite avant la
 *    navigation est encore là après ;
 *  - assez d'arbre de rendu pour que l'invite se construise, se lise et se
 *    clique : des nœuds qui retiennent leur texte, leurs enfants, leurs écouteurs,
 *    et une racine fantôme dont le mode est noté.
 *
 * Ce qu'il n'imite pas, et qui est dit plutôt que caché : le DOM y est réduit à
 * ce que `modele-champs.js` lit d'un champ, il n'y a ni mise en page ni cascade ni
 * véritable encapsulation de racine fantôme, et `HTMLInputElement.prototype` n'a
 * pas de mutateur `value` (le remplissage passe donc par l'affectation de repli).
 * Ce qui se vérifie ici est le **protocole**, pas le rendu ; le rendu se vérifie en
 * pilotant un vrai navigateur, et docs/extension.md §11 dit lequel des deux prouve
 * quoi.
 */

import nodeCrypto from "node:crypto";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const SOURCE_MODELE = readFileSync(new URL("../src/contenu/modele-champs.js", import.meta.url), "utf8");
// Chargé dans le même monde isolé que les deux autres, comme le manifeste le
// fait : sans lui, `afficherSuggestion` sort tout de suite et la bulle de mot de
// passe fort ne pourrait pas être exercée ici.
const SOURCE_GENERATEUR = readFileSync(
  new URL("../src/contenu/generateur-mdp.js", import.meta.url),
  "utf8",
);
// Le logo, dans le même monde isolé et au même rang que le manifeste : sans
// lui, `poserLaMarque` retomberait sur le cadenas dessiné et les tests ne
// verraient jamais le chemin normal.
const SOURCE_MARQUE = readFileSync(
  new URL("../src/contenu/marque-sidvault.js", import.meta.url),
  "utf8",
);
// Les jetons et la feuille des surfaces injectées, au même rang que le
// manifeste les déclare. Sans eux, `contenu.js` retomberait sur sa palette de
// repli et les tests ne verraient jamais le chemin normal — même raison que
// pour le logo ci-dessus.
const SOURCE_THEME = readFileSync(
  new URL("../src/contenu/theme-sidvault.js", import.meta.url),
  "utf8",
);
const SOURCE_CONTENU = readFileSync(new URL("../src/contenu/contenu.js", import.meta.url), "utf8");

/**
 * De quoi exercer `SidVaultTheme.adopter`.
 *
 * Un contexte `vm` n'a pas de `CSSStyleSheet` : sans cette classe, `adopter`
 * lèverait, serait rattrapé par son propre `catch`, et le chemin normal ne
 * serait jamais parcouru en test. Elle retient le texte adopté, ce qui permet
 * de vérifier **ce qui** est injecté dans une racine fantôme et pas seulement
 * qu'on y injecte quelque chose.
 */
class FausseFeuilleDeStyle {
  constructor() {
    this.cssText = "";
  }

  replaceSync(texte) {
    this.cssText = String(texte);
  }
}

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
    // Un rectangle complet, pas seulement largeur/hauteur : `positionnerIcone`
    // (contenu.js) lit aussi `top`, `bottom` et `right` pour ancrer l'icône
    // de remplissage rapide et décider si le champ est visible. Modifiable par
    // `deplacerChamp`, pour imiter un champ qui bouge sans défilement.
    rect: { width: 220, height: 26, top: 100, bottom: 126, left: 20, right: 240 },
    getBoundingClientRect: () => ({ ...champ.rect }),
    // Styles calculés propres à ce champ (`padding-right`, par exemple), lus
    // par la fausse `getComputedStyle` de la fenêtre.
    styleCalcule: {},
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

/**
 * Un nœud de rendu, juste assez réel pour que l'invite d'enregistrement se
 * construise, se lise et se clique.
 *
 * Il retient son texte, ses enfants, ses écouteurs et le mode de sa racine
 * fantôme. Il n'encapsule rien : un test peut lire ce qu'un vrai navigateur
 * cacherait derrière une racine fermée, ce qui est indispensable pour vérifier le
 * texte de l'invite et ne prouve évidemment rien sur l'encapsulation elle-même —
 * celle-là ne se vérifie que dans un vrai navigateur.
 */
function creerNoeud(nom) {
  const ecouteurs = new Map();
  const attributs = new Map();
  const noeud = {
    tagName: String(nom).toUpperCase(),
    type: "",
    value: "",
    placeholder: "",
    textContent: "",
    hidden: false,
    disabled: false,
    enfants: [],
    ombre: null,
    modeDOmbre: null,
    parent: null,
    // Retient ce qui est posé, pour que `getBoundingClientRect` rende où
    // l'élément a été placé : `positionnerIcone` mesure l'hôte de l'icône
    // après l'avoir placé, pour compenser un bloc conteneur décalé.
    style: {
      valeurs: {},
      setProperty(nom, valeur) {
        noeud.style.valeurs[nom] = valeur;
      },
    },
    getBoundingClientRect() {
      const px = (nom) => parseFloat(noeud.style.valeurs[nom]) || 0;
      const top = px("top");
      const left = px("left");
      return { top, left, width: px("width"), height: px("height"), bottom: top + px("height"), right: left + px("width") };
    },
    // Fonctionnels, pas des coquilles vides : `invite()` ci-dessous s'en sert
    // pour distinguer l'hôte de l'invite d'enregistrement de celui de
    // l'icône de remplissage rapide — les deux vivent maintenant dans
    // `document.body`, et un attribut posé mais jamais relu ne le
    // permettrait pas.
    setAttribute(nomAttribut, valeur) {
      attributs.set(nomAttribut, String(valeur));
    },
    getAttribute(nomAttribut) {
      return attributs.has(nomAttribut) ? attributs.get(nomAttribut) : null;
    },
    append(...ajouts) {
      for (const ajout of ajouts) {
        ajout.parent = noeud;
        noeud.enfants.push(ajout);
      }
    },
    remove() {
      const place = noeud.parent?.enfants.indexOf(noeud) ?? -1;
      if (place !== -1) noeud.parent.enfants.splice(place, 1);
      noeud.parent = null;
    },
    addEventListener(type, rappel) {
      if (!ecouteurs.has(type)) ecouteurs.set(type, []);
      ecouteurs.get(type).push(rappel);
    },
    async declencher(type) {
      for (const rappel of [...(ecouteurs.get(type) ?? [])]) await rappel({ type, target: noeud });
    },
    attachShadow(options) {
      noeud.modeDOmbre = options?.mode ?? null;
      noeud.ombre = creerNoeud("racine-fantome");
      noeud.ombre.parent = noeud;
      // Le tableau que `SidVaultTheme.adopter` remplace. Le laisser vide plutôt
      // qu'absent permet de distinguer « aucune feuille adoptée » de « racine
      // qui n'accepte pas d'en recevoir ».
      noeud.ombre.adoptedStyleSheets = [];
      return noeud.ombre;
    },
  };
  return noeud;
}

/** Tout le texte d'un arbre de nœuds, racine fantôme comprise. */
export function texteDe(noeud) {
  if (noeud === null || noeud === undefined) return "";
  const propre = typeof noeud.textContent === "string" ? noeud.textContent : "";
  const dessous = [noeud.ombre, ...(noeud.enfants ?? [])].map(texteDe).join(" ");
  return `${propre} ${dessous}`.trim();
}

/** Tous les nœuds d'un arbre, racine fantôme comprise. */
function tousLesNoeuds(noeud) {
  if (noeud === null || noeud === undefined) return [];
  return [noeud, ...[noeud.ombre, ...(noeud.enfants ?? [])].flatMap(tousLesNoeuds)];
}

function creerDocument(champsVoulus) {
  const ecouteurs = new Map();
  const formulaire = { getAttribute: (nom) => (nom === "id" ? "formulaire-essai" : null) };

  const document = {
    forms: [formulaire],
    defaultView: null,
    body: creerNoeud("body"),
    documentElement: creerNoeud("html"),
    addEventListener(type, rappel) {
      if (!ecouteurs.has(type)) ecouteurs.set(type, []);
      ecouteurs.get(type).push(rappel);
    },
    /**
     * Déclenche un événement sur le document, à la façon d'un événement
     * bouillonnant capté par un écouteur posé sur `document`.
     *
     * `supplement` porte ce que l'écouteur lit en plus du type et de la cible —
     * `key` pour un `keydown`, par exemple.
     */
    declencher(type, cible, supplement = {}) {
      for (const rappel of [...(ecouteurs.get(type) ?? [])]) {
        rappel({ type, target: cible, ...supplement });
      }
    },
    createElement: (nom) => creerNoeud(nom),
    /**
     * Ce que la page pose au-dessus de ses champs (boutons, bandeaux), par
     * `poserCalque`. Le premier est le plus haut, comme dans le vrai
     * `elementsFromPoint`. Les champs eux-mêmes n'y figurent pas : rien
     * trouvé vaut « le champ est au premier plan ».
     */
    calques: [],
    elementsFromPoint: (x, y) =>
      document.calques.filter((c) => {
        const r = c.getBoundingClientRect();
        return x >= r.left && x <= r.right && y >= r.top && y <= r.bottom;
      }),
    // Même nœud factice que `createElement`, l'espace de noms ignoré : ce
    // double n'a pas besoin de distinguer HTML et SVG pour ce que les tests
    // vérifient (structure, texte, attributs) — seul un vrai navigateur fait
    // la différence de rendu, et ça ne se prouve pas ici.
    createElementNS: (_espaceDeNoms, nom) => creerNoeud(nom),
    querySelectorAll: () => document.champs,
    // Recherche dans l'arbre réel (`enfants`), pas une approximation : c'est
    // exactement ce que `positionnerIcone` interroge pour savoir si son champ
    // ancré vit toujours dans la page. Les champs de `document.champs` sont
    // toujours considérés présents : ce double ne les attache à aucun arbre
    // (voir `creerChamp`), mais ils représentent bien de vrais champs de la
    // page pour tout le reste de ce fichier.
    contains(noeud) {
      if ((document.champs ?? []).includes(noeud)) return true;
      const visite = (depuis) => {
        if (depuis === noeud) return true;
        return (depuis?.enfants ?? []).some(visite);
      };
      return visite(document.body) || visite(document.documentElement);
    },
  };

  document.champs = (champsVoulus ?? []).map((a) => creerChamp(a, document, formulaire));
  return document;
}

function creerFenetre(document, origine, origineDuSommet) {
  const ecouteurs = new Map();
  const fenetre = {
    matchMedia: () => ({ matches: false }),
    // Lu par `positionnerIcone` (contenu.js) pour décider si le champ ancré
    // est dans la partie visible de la fenêtre.
    innerHeight: 900,
    addEventListener(type, rappel) {
      if (!ecouteurs.has(type)) ecouteurs.set(type, []);
      ecouteurs.get(type).push(rappel);
    },
    // `pagehide` compte : c'est par lui que le script de contenu tranche une
    // soumission molle dont la page s'en va avant le contrôle différé.
    declencher(type) {
      for (const rappel of [...(ecouteurs.get(type) ?? [])]) rappel({ type });
    },
    getComputedStyle: (element) => ({
      visibility: "visible",
      display: "block",
      opacity: "1",
      ...(element?.styleCalcule ?? {}),
    }),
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
 * `pastilleInitiale` imite ce que Manifest V3 rend inévitable : le texte de
 * badge vit dans le navigateur et **survit** à l'arrêt du service worker, alors
 * que la mémoire qui l'a posé disparaît avec lui. La poser avant l'import du
 * module, c'est rejouer un service worker qui redémarre devant une pastille
 * qu'il n'a pas écrite et dont il ne sait rien.
 *
 * @param {{pastilleInitiale?: string}} [options]
 * @returns {Promise<object>} l'objet de pilotage décrit par ses propres méthodes.
 */
export async function creerFauxNavigateur(options = {}) {
  /** @type {Array<object>} */
  const cadres = [];
  /** @type {Array<Function>} */
  const ecouteursWorker = [];
  /** Tout ce qui est passé à `chrome.tabs.sendMessage`, sans exception. */
  const versLesCadres = [];
  /** Tout ce qui est arrivé au service worker, et de qui. */
  const versLeWorker = [];
  /** Écouteurs des deux événements d'onglet auxquels le service worker s'abonne. */
  const surChargement = [];
  const surFermeture = [];
  /**
   * Texte de la pastille de l'icône, par onglet.
   *
   * La clé `undefined` est celle de la pastille **globale**, posée sans `tabId` :
   * c'est ainsi que Chrome distingue l'apparence par défaut de l'icône de celle
   * d'un onglet précis, et le service worker se sert des deux.
   */
  const pastilles = new Map();
  if (typeof options.pastilleInitiale === "string") {
    pastilles.set(undefined, options.pastilleInitiale);
  }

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

  /**
   * Détruit les cadres d'un onglet, comme une navigation ou une fermeture le fait.
   *
   * **Ce qui est imité ici est décisif pour tout ce jalon.** Un cadre détruit ne
   * reçoit plus rien, n'envoie plus rien, et — le point que le premier essai de ce
   * fichier manquait — la réponse à un message qu'il avait déjà envoyé ne lui
   * parvient jamais : son contexte JavaScript n'existe plus, donc rien n'y
   * s'exécute. Sans cela, la page qui vient de disparaître continuait d'afficher
   * l'invite dans le faux navigateur, et un test qui prétend vérifier qu'elle
   * survit à la navigation ne vérifiait rien du tout.
   *
   * Ce qui n'est pas imité, parce que c'est ainsi que Chrome se comporte : un
   * message **déjà parti** vers le service worker lui parvient bien. C'est
   * exactement ce sur quoi la correction repose.
   */
  function detruireLesCadres(tabId) {
    for (let i = cadres.length - 1; i >= 0; i -= 1) {
      if (cadres[i].tabId !== tabId) continue;
      cadres[i].detruit = true;
      cadres[i].ecouteurs.length = 0;
      cadres.splice(i, 1);
    }
  }

  /** Une promesse qui ne sera ni tenue ni rejetée : la page n'est plus là pour la voir. */
  function jamais() {
    return new Promise(() => {});
  }

  /** Un événement de `chrome.tabs`, avec les trois méthodes que Chrome expose. */
  function registreDEcouteurs(liste) {
    return {
      addListener: (rappel) => liste.push(rappel),
      removeListener: (rappel) => {
        const place = liste.indexOf(rappel);
        if (place !== -1) liste.splice(place, 1);
      },
      hasListener: (rappel) => liste.includes(rappel),
    };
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
      // Le service worker s'y abonne pour savoir qu'une page est prête et qu'un
      // onglet a disparu. Ni l'un ni l'autre ne livre d'URL : c'est ce que Chrome
      // fait sans la permission `tabs`, et le service worker n'en lit aucune.
      //
      // `removeListener` et `hasListener` comptent : le service worker ne pose ces
      // écouteurs que pendant qu'une proposition attend, et les retire ensuite. Un
      // faux navigateur qui accepterait `addListener` en ignorant le reste cacherait
      // le fait qu'il ne les retire jamais.
      onUpdated: registreDEcouteurs(surChargement),
      onRemoved: registreDEcouteurs(surFermeture),
    },
    action: {
      setBadgeText({ tabId, text }) {
        pastilles.set(tabId, text);
        return Promise.resolve();
      },
      setBadgeBackgroundColor() {
        return Promise.resolve();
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
      const cadre = {
        tabId,
        frameId,
        origine,
        origineDuSommet,
        ecouteurs: [],
        document: null,
        fenetre: null,
        detruit: false,
      };

      if (muet) {
        cadre.ecouteurs.push(() => true);
      } else if (script) {
        const document = creerDocument(champs);
        const fenetre = creerFenetre(document, origine, origineDuSommet);
        cadre.document = document;
        cadre.fenetre = fenetre;

        const bac = {
          window: fenetre,
          document,
          location: fenetre.location,
          setTimeout,
          clearTimeout,
          // L'icône suit son champ image par image. `unref` : cette boucle ne
          // s'arrête qu'à la fermeture de l'icône, et ne doit pas retenir le
          // processus de test une fois les tests finis.
          requestAnimationFrame: (rappel) => setTimeout(() => rappel(performance.now()), 4).unref(),
          HTMLInputElement: class HTMLInputElement {},
          // `generateur-mdp.js` n'a besoin que de celui-là, et Node l'implémente
          // au standard Web Crypto : le test exerce donc le même contrat qu'un
          // vrai navigateur, comme le fait déjà `aide.js`.
          crypto: nodeCrypto.webcrypto,
          Event: class Event {
            constructor(type, options = {}) {
              this.type = type;
              Object.assign(this, options);
            }
          },
          chrome: {
            runtime: {
              onMessage: { addListener: (rappel) => cadre.ecouteurs.push(rappel) },
              sendMessage: (message) => {
                if (cadre.detruit) return jamais();
                const promesse = auWorker(message, expediteurDeCadre(cadre));
                return new Promise((resoudre, rejeter) => {
                  promesse.then(
                    (valeur) => {
                      if (!cadre.detruit) resoudre(valeur);
                    },
                    (echec) => {
                      if (!cadre.detruit) rejeter(echec);
                    },
                  );
                });
              },
            },
          },
          CSSStyleSheet: FausseFeuilleDeStyle,
        };
        const contexte = vm.createContext(bac);
        vm.runInContext(SOURCE_MODELE, contexte, { filename: "modele-champs.js" });
        vm.runInContext(SOURCE_GENERATEUR, contexte, { filename: "generateur-mdp.js" });
        vm.runInContext(SOURCE_MARQUE, contexte, { filename: "marque-sidvault.js" });
        vm.runInContext(SOURCE_THEME, contexte, { filename: "theme-sidvault.js" });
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

    /* ---------------------------------------------------------------- *
     * Piloter la page
     * ---------------------------------------------------------------- */

    /** Tape une valeur dans un champ, événement `input` compris. */
    async taper(cadre, indice, valeur) {
      const champ = cadre.document.champs[indice];
      champ.value = valeur;
      cadre.document.declencher("input", champ);
      await souffler();
    },

    /** Soumet le formulaire : l'événement `submit` que le navigateur émet. */
    async soumettre(cadre) {
      cadre.document.declencher("submit", cadre.document.champs[0] ?? null);
      await souffler();
    },

    /** Appuie sur Entrée dans un champ — début d'une soumission molle présumée. */
    async entrer(cadre, indice = 0) {
      cadre.document.declencher("keydown", cadre.document.champs[indice] ?? null, { key: "Enter" });
      await souffler();
    },

    /** Clique sur un bouton de soumission — l'autre début d'une soumission molle. */
    async cliquerSurUnBouton(cadre) {
      cadre.document.declencher("click", { closest: () => ({ tagName: "BUTTON" }) });
      await souffler();
    },

    /** Retire les champs de la page : ce que voit le contrôle de soumission molle. */
    async retirerLesChamps(cadre) {
      cadre.document.champs = [];
      await souffler();
    },

    /** Émet `pagehide`, comme le navigateur au départ d'une page. */
    async quitterLaPage(cadre) {
      cadre.fenetre?.declencher("pagehide");
      await souffler();
    },

    /* ---------------------------------------------------------------- *
     * Piloter l'onglet
     * ---------------------------------------------------------------- */

    /**
     * Rejoue une navigation.
     *
     * Les cadres de l'onglet disparaissent — c'est ce qui arrive au script de
     * contenu, et c'est tout le défaut que ce jalon corrige — puis un cadre neuf
     * les remplace, éventuellement sur une autre origine, et le chargement se
     * termine. `origine: null` joue une page où le script de contenu n'existe pas,
     * une page http par exemple.
     */
    async naviguer({ tabId = 1, origine = "https://demo.sidvault.invalid", champs = [] } = {}) {
      detruireLesCadres(tabId);
      // Chrome remet à zéro l'état par onglet de l'action — pastille, titre, icône —
      // dès que l'onglet change de document. Constaté en pilotant : la pastille
      // posée au moment de la saisie était vide sur la page d'arrivée, là où elle a
      // tout son sens. Le faux navigateur l'imite pour que la régression échoue ici
      // plutôt qu'à l'écran.
      pastilles.delete(tabId);
      const cadre =
        origine === null ? null : navigateur.ajouterCadre({ tabId, frameId: 0, origine, champs });
      await navigateur.chargementTermine(tabId);
      return cadre;
    },

    /** `chrome.tabs.onUpdated` avec `status: "complete"`, et rien d'autre. */
    async chargementTermine(tabId = 1) {
      for (const rappel of [...surChargement]) rappel(tabId, { status: "complete" }, { id: tabId });
      await souffler();
    },

    /** Ferme l'onglet : ses cadres disparaissent, `chrome.tabs.onRemoved` part. */
    async fermerLOnglet(tabId = 1) {
      detruireLesCadres(tabId);
      for (const rappel of [...surFermeture]) {
        rappel(tabId, { windowId: 1, isWindowClosing: false });
      }
      await souffler();
    },

    /** Texte de la pastille posée sur l'icône pour cet onglet. */
    pastille(tabId = 1) {
      return pastilles.get(tabId) ?? "";
    },

    /**
     * Texte de la pastille **globale** — celle posée sans `tabId`, qui dit si le
     * coffre est déverrouillé et rien d'autre.
     */
    pastilleGlobale() {
      return pastilles.get(undefined) ?? "";
    },

    /**
     * Oublie ce que le navigateur affiche, sans rien dire au service worker.
     *
     * Sert à rejouer le désaccord que Manifest V3 rend possible : la pastille et
     * l'état du coffre ne se sont pas parlé depuis un moment, parce que
     * l'événement qui les accordait est passé pendant que le service worker
     * était arrêté. Ce qui doit les remettre d'accord est le prochain `Status`,
     * jamais un sondage.
     */
    oublierLesPastilles() {
      pastilles.clear();
    },

    /**
     * Combien d'écouteurs d'événements d'onglet le service worker tient posés.
     *
     * Doit être nul quand rien n'attend : un écouteur posé en permanence
     * réveillerait le service worker à chaque chargement de page de chaque onglet,
     * et — plus important — Manifest V3 ressusciterait un service worker arrêté pour
     * une proposition qu'il a justement perdue.
     */
    ecouteursDOnglet() {
      return surChargement.length + surFermeture.length;
    },

    /* ---------------------------------------------------------------- *
     * Lire l'invite
     * ---------------------------------------------------------------- */

    /**
     * L'invite d'enregistrement affichée dans ce cadre, ou `null`.
     *
     * L'hôte est le dernier nœud ajouté au corps du document, et son contenu vit
     * dans sa racine fantôme. Les hôtes du remplissage rapide (icône, panneau)
     * vivent au même endroit : ils se marquent eux-mêmes, on les écarte ici.
     */
    invite(cadre) {
      const noeudsDuCorps = (cadre?.document?.body.enfants ?? []).filter(
        (n) => n.getAttribute?.("data-sidvault-role") == null,
      );
      const hote = noeudsDuCorps.at(-1) ?? null;
      if (hote === null || hote.ombre === null) return null;
      const noeuds = tousLesNoeuds(hote);
      return {
        hote,
        modeDOmbre: hote.modeDOmbre,
        texte: texteDe(hote),
        champNom: noeuds.find((n) => n.tagName === "INPUT") ?? null,
        boutons: noeuds.filter((n) => n.tagName === "BUTTON"),
        bouton(libelle) {
          return noeuds.find((n) => n.tagName === "BUTTON" && n.textContent === libelle) ?? null;
        },
      };
    },

    /**
     * Les hôtes du remplissage rapide présents dans ce cadre.
     *
     * Ils se marquent eux-mêmes d'un `data-sidvault-role`, précisément parce que
     * leurs racines fantômes sont fermées et qu'il faut pouvoir les distinguer
     * sans les ouvrir. Une liste vide veut dire qu'aucune icône n'a été posée —
     * ce qui doit être le cas dans un cadre qui ne partage pas l'origine du
     * document de premier niveau.
     */
    hotesDeRemplissageRapide(cadre) {
      return (cadre?.document?.body.enfants ?? []).filter(
        (n) => n.getAttribute?.("data-sidvault-role") === "remplissage-rapide",
      );
    },

    /**
     * La marque posée dans l'icône de remplissage rapide de ce cadre, ou
     * `null` si aucune icône n'existe.
     *
     * Rend de quoi distinguer les deux formes que `poserLaMarque` peut
     * produire — le logo (une image) ou le cadenas de repli (un SVG) — sans
     * ouvrir la racine fantôme autrement que par ce double, qui n'en encapsule
     * rien.
     */
    marqueDeRemplissageRapide(cadre) {
      const hote = (cadre?.document?.body.enfants ?? []).find(
        (n) => n.getAttribute?.("data-sidvault-role") === "remplissage-rapide",
      );
      if (hote === undefined) return null;
      const noeuds = tousLesNoeuds(hote);
      const image = noeuds.find((n) => n.tagName === "IMG") ?? null;
      return {
        image,
        source: image?.src ?? null,
        cadenas: noeuds.find((n) => n.tagName === "SVG") ?? null,
      };
    },

    /**
     * La bulle de suggestion de mot de passe fort affichée dans ce cadre, ou
     * `null`.
     *
     * Reconnue à son titre plutôt qu'à un attribut : son hôte n'en porte pas, et
     * lui en faire porter un pour les besoins d'un test serait écrire le test
     * dans le code de production.
     */
    suggestion(cadre) {
      const hote = (cadre?.document?.body.enfants ?? []).find((n) =>
        texteDe(n).includes("Mot de passe fort suggéré"),
      );
      if (hote === undefined) return null;
      const noeuds = tousLesNoeuds(hote);
      return {
        hote,
        texte: texteDe(hote),
        bouton(libelle) {
          return noeuds.find((n) => n.tagName === "BUTTON" && n.textContent === libelle) ?? null;
        },
      };
    },

    /** Position et taille posées sur l'hôte de l'icône de ce cadre, en nombres. */
    placementIcone(cadre) {
      const [hote] = navigateur.hotesDeRemplissageRapide(cadre);
      if (hote === undefined) return null;
      const v = hote.style.valeurs;
      return { display: v.display, top: parseFloat(v.top), left: parseFloat(v.left), taille: parseFloat(v.width) };
    },

    /** Déplace un champ sans aucun événement, comme une animation ou un réaffichage. */
    deplacerChamp(cadre, indice, { top, left }) {
      const r = cadre.document.champs[indice].rect;
      Object.assign(r, { top, left, bottom: top + r.height, right: left + r.width });
    },

    /** Pose un élément de la page au-dessus des autres, à ce rectangle. */
    poserCalque(cadre, { top, left, width, height }) {
      const calque = { getBoundingClientRect: () => ({ top, left, width, height, bottom: top + height, right: left + width }) };
      cadre.document.calques.unshift(calque);
      return calque;
    },

    /** Donne le focus à un champ, comme le navigateur le fait sur un clic dedans. */
    async focaliser(cadre, indice) {
      cadre.document.declencher("focusin", cadre.document.champs[indice] ?? null);
      await souffler();
    },

    /**
     * Attend que l'invite paraisse dans ce cadre, et la rend.
     *
     * L'attente est en vraies millisecondes, jusqu'à deux secondes : le contrôle de
     * soumission molle du script de contenu est un minuteur de sept cents
     * millisecondes, et une boucle de tours de boucle ne l'atteindrait pas.
     */
    async attendreLInvite(cadre) {
      for (let essai = 0; essai < 400; essai += 1) {
        const invite = navigateur.invite(cadre);
        if (invite !== null) return invite;
        await navigateur.patienter(5);
      }
      throw new Error("aucune invite affichée");
    },

    /** Laisse passer les tours de boucle, pour qu'une absence veuille dire quelque chose. */
    async reposer(tours = 40) {
      for (let i = 0; i < tours; i += 1) await souffler();
    },

    /**
     * Attend un vrai délai.
     *
     * À employer avant d'affirmer qu'une soumission molle **n'a pas** produit
     * d'invite : le contrôle qui tranche court sur un minuteur de sept cents
     * millisecondes, et conclure avant qu'il ait couru serait conclure trop tôt.
     */
    async patienter(millisecondes) {
      await new Promise((r) => setTimeout(r, millisecondes));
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
 * Un formulaire de **changement** de mot de passe : actuel, nouveau, confirmer.
 *
 * `MODES.nouveauMotDePasse` le couvre au même titre qu'une inscription, mais les
 * deux ne se remplissent pas de la même façon : c'est l'**actuel** qui se remplit
 * depuis le coffre (`modele-champs.js`, `repartirMotsDePasse`), et le
 * **nouveau** qui reçoit un mot de passe tiré au sort. Ce formulaire est celui
 * qui distingue les deux.
 *
 * Les clés sont les **attributs** que `modele-champs.js::decrire` relit
 * (`name`, `autocomplete`, `type`…), et non les noms français des champs du
 * descripteur : ce que `creerChamp` fabrique est un élément, pas un
 * descripteur. Le `name` compte ici — c'est lui, et lui seul, qui distingue la
 * confirmation du nouveau mot de passe, les deux portant le même
 * `autocomplete="new-password"`.
 */
export function champsDeChangementDeMotDePasse() {
  return [
    { type: "password", name: "current_password", autocomplete: "current-password" },
    { type: "password", name: "new_password", autocomplete: "new-password" },
    { type: "password", name: "confirm_password", autocomplete: "new-password" },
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
