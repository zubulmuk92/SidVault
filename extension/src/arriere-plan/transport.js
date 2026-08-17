/*
 * ════════════════════════════ LA COUTURE ════════════════════════════
 *
 * Tout ce qui sort de cette extension vers un binaire local passe par ici, et
 * par rien d'autre. C'est le seul fichier de l'extension qui nomme
 * `chrome.runtime.connectNative`.
 *
 * **Ce qui n'existe pas encore.** `sidvault-proxy` n'est pas écrit
 * (docs/design.md §11, jalon J4). Aucune installation ne déclare donc l'hôte de
 * native messaging `ch.sidvault.proxy`, et toute connexion échoue. Ce fichier ne
 * fait pas semblant : il rend `ECHECS.relaisAbsent`, que la fenêtre affiche en
 * français, avec ce qui manque. Il n'y a **aucun repli silencieux** vers des
 * données inventées — le transport de démonstration existe (`transport-factice.js`)
 * mais ne s'active que sur un clic explicite dans la fenêtre, et se signale
 * bruyamment tant qu'il est actif.
 *
 * **Ce qui changera le jour où le relais existera.** Rien dans ce fichier, si le
 * relais respecte la forme décrite dans `../commun/protocole.js` et dans
 * docs/extension.md §3 : une trame JSON par requête, `{ id, kind, args }`, une
 * trame JSON par réponse, `{ id, ok, … }`, et des trames d'événement sans `id`.
 * Si la forme retenue diffère, ce fichier est le seul à réécrire.
 *
 * ════════════════════════════════════════════════════════════════════
 */

import { ECHECS, HOTE_NATIF, VERSION_PONT, texteEchec } from "../commun/protocole.js";

/** Échec de transport. Ne porte qu'un code : jamais une valeur, jamais un secret. */
export class EchecTransport extends Error {
  constructor(code) {
    super(texteEchec(code));
    this.name = "EchecTransport";
    this.code = code;
  }
}

/** Délai au-delà duquel le relais est considéré muet. */
const DELAI_REPONSE = 10_000;

/**
 * Transport réel : un port de native messaging vers `sidvault-proxy`.
 *
 * Un port persistant plutôt qu'un `sendNativeMessage` par requête, parce que
 * `sendNativeMessage` relance un processus à chaque message : le relais
 * rouvrirait le named pipe et refarait la poignée de main `Hello` du protocole
 * pour chaque demande (docs/design.md §5.2). Un port unique laisse le relais
 * tenir une connexion, et laisse l'agent pousser ses événements.
 */
export function creerTransportNatif(options = {}) {
  const delai = options.delai ?? DELAI_REPONSE;
  const nomHote = options.hote ?? HOTE_NATIF;

  let port = null;
  let prochainId = 1;
  /** @type {Map<number, {resoudre: Function, rejeter: Function, minuteur: unknown}>} */
  const enAttente = new Map();
  let auMoinsUneReponse = false;
  const abonnes = new Set();

  function connecter() {
    if (port !== null) return port;

    // `connectNative` ne lève pas quand l'hôte manque : l'échec arrive par
    // `onDisconnect`. C'est pourquoi la distinction entre « relais absent » et
    // « relais interrompu » se fait sur `auMoinsUneReponse` et non sur le texte
    // de `lastError`, qui est en anglais et n'est pas un contrat.
    try {
      port = chrome.runtime.connectNative(nomHote);
    } catch {
      port = null;
      throw new EchecTransport(ECHECS.relaisAbsent);
    }

    port.onMessage.addListener((trame) => {
      auMoinsUneReponse = true;
      if (!trame || typeof trame !== "object") return;

      // Trame sans `id` : un événement poussé par l'agent, relayé tel quel
      // (`Event::StateChanged` de `crates/sidvault-proto/src/response.rs`).
      if (trame.id === undefined || trame.id === null) {
        for (const abonne of abonnes) {
          try {
            abonne(trame);
          } catch {
            /* un abonné fautif ne casse pas le transport */
          }
        }
        return;
      }

      const attente = enAttente.get(trame.id);
      if (!attente) return;
      enAttente.delete(trame.id);
      clearTimeout(attente.minuteur);
      attente.resoudre(trame);
    });

    port.onDisconnect.addListener(() => {
      // Lire `lastError` évite l'avertissement de la console ; sa valeur n'est
      // jamais réutilisée, et surtout jamais affichée.
      void chrome.runtime.lastError;
      const code = auMoinsUneReponse ? ECHECS.relaisInterrompu : ECHECS.relaisAbsent;
      port = null;
      for (const [, attente] of enAttente) {
        clearTimeout(attente.minuteur);
        attente.rejeter(new EchecTransport(code));
      }
      enAttente.clear();
    });

    return port;
  }

  return {
    nom: "natif",
    maquette: false,

    /**
     * Envoie une requête et attend sa réponse.
     *
     * @param {{kind: string, args?: object}} requete
     * @returns {Promise<object>} trame de réponse brute.
     */
    envoyer(requete) {
      return new Promise((resoudre, rejeter) => {
        let canal;
        try {
          canal = connecter();
        } catch (echec) {
          rejeter(echec);
          return;
        }

        const id = prochainId;
        prochainId += 1;

        const minuteur = setTimeout(() => {
          enAttente.delete(id);
          rejeter(new EchecTransport(ECHECS.relaisMuet));
        }, delai);

        enAttente.set(id, { resoudre, rejeter, minuteur });

        try {
          canal.postMessage({ pont: VERSION_PONT, id, kind: requete.kind, args: requete.args ?? {} });
        } catch {
          enAttente.delete(id);
          clearTimeout(minuteur);
          port = null;
          rejeter(new EchecTransport(ECHECS.relaisAbsent));
        }
      });
    },

    /** S'abonne aux trames d'événement poussées par l'agent. */
    surEvenement(rappel) {
      abonnes.add(rappel);
      return () => abonnes.delete(rappel);
    },

    fermer() {
      if (port !== null) {
        try {
          port.disconnect();
        } catch {
          /* déjà fermé */
        }
        port = null;
      }
    },
  };
}
