/*
 * Autorisations de remplissage : ce que le service worker a promis, à qui, et
 * pour combien de temps.
 *
 * **Pourquoi ce registre existe.** Le secret d'un remplissage ne part plus vers
 * la page : c'est le cadre qui le réclame, et le service worker le lui renvoie
 * comme réponse à sa propre demande (docs/extension.md §6). Le service worker
 * devient donc une surface qu'un cadre peut interroger, et une surface
 * interrogeable qui répond sans vérifier est un oracle. Ce fichier est ce qui
 * l'empêche d'en être un.
 *
 * Une autorisation est délibérément la plus étroite possible :
 *
 *  - **une entrée** : celle sur laquelle l'utilisateur a cliqué, et pas une
 *    autre. Un cadre qui réclame un autre identifiant est refusé, ce qui est le
 *    point important — sans cela, un cadre compromis parcourrait le coffre ;
 *  - **un genre** : un identifiant, ou un code à usage unique. Le cadre ne
 *    choisit pas ce qu'il reçoit ;
 *  - **un onglet et une origine** : celle du document de premier niveau, telle
 *    que le service worker l'a calculée depuis l'URL de l'onglet. Les deux sont
 *    revérifiés contre ce que **le navigateur** dit de l'expéditeur, jamais
 *    contre ce que le message prétend (docs/design.md §6.2 point 3) ;
 *  - **un seul usage** : servie une fois, l'autorisation est morte. Un cadre qui
 *    réclame deux fois est refusé la seconde ;
 *  - **une durée courte** : `VIE_AUTORISATION`. Passé ce délai, plus rien.
 *
 * **Rien de secret n'entre ici.** Le registre ne voit ni identifiant, ni mot de
 * passe, ni code : il ne garde qu'un jeton aléatoire, un identifiant d'entrée,
 * une origine et une horloge. Les seules annotations qu'il porte sont les
 * quelques miettes non secrètes que le service worker doit se rappeler entre le
 * moment où il sert et le moment où il rend compte à sa fenêtre — un code
 * d'échec, les secondes restantes d'un code TOTP.
 */

/**
 * Durée de vie d'une autorisation, en millisecondes.
 *
 * Dix secondes. L'échange qu'elle couvre est entièrement local : le cadre
 * réclame, le service worker interroge l'agent par le relais, la réponse
 * revient. Le transport considère d'ailleurs le relais muet au bout de dix
 * secondes (`transport.js`), donc une autorisation qui vivrait plus longtemps ne
 * couvrirait qu'un échange déjà abandonné. Plus court serait fragile sur une
 * machine chargée ; plus long laisserait traîner une promesse dont plus personne
 * n'attend rien.
 */
export const VIE_AUTORISATION = 10_000;

/**
 * Raisons de refus.
 *
 * Elles servent aux tests et à la lecture du code, et **ne sortent pas du
 * service worker** : le cadre qui se fait refuser reçoit un refus nu, sans
 * motif. C'est la même prudence que celle de l'agent, qui regroupe ses quatre
 * raisons de refus d'origine sous une seule erreur pour qu'une page hostile ne
 * cartographie pas la règle par essais successifs.
 */
export const MOTIFS = Object.freeze({
  inconnue: "inconnue",
  dejaServie: "deja-servie",
  expiree: "expiree",
  autreOnglet: "autre-onglet",
  autreOrigine: "autre-origine",
  autreEntree: "autre-entree",
  autreGenre: "autre-genre",
});

/** Jeton aléatoire de 128 bits, en hexadécimal. */
function jetonAleatoire() {
  const octets = new Uint8Array(16);
  crypto.getRandomValues(octets);
  return [...octets].map((o) => o.toString(16).padStart(2, "0")).join("");
}

/**
 * Crée un registre d'autorisations.
 *
 * L'horloge et le tirage au sort sont injectables pour que les tests puissent
 * faire expirer une autorisation sans attendre, et pour rien d'autre : le
 * service worker les laisse tous les deux par défaut.
 *
 * @param {{horloge?: () => number, vie?: number, tirage?: () => string}} options
 */
export function creerRegistre(options = {}) {
  const horloge = options.horloge ?? (() => Date.now());
  const vie = options.vie ?? VIE_AUTORISATION;
  const tirage = options.tirage ?? jetonAleatoire;

  /** @type {Map<string, {tabId: unknown, id: string, genre: string, origine: string, expire: number, servie: boolean, echec: string|null, annotation: object}>} */
  const parJeton = new Map();

  /** Retire ce qui a expiré. Appelé à chaque ouverture : rien ne s'accumule. */
  function balayer() {
    const maintenant = horloge();
    for (const [jeton, autorisation] of parJeton) {
      if (autorisation.expire <= maintenant) parJeton.delete(jeton);
    }
  }

  return {
    /**
     * Ouvre une autorisation et rend son jeton.
     *
     * Une autorisation déjà ouverte pour le **même onglet** est révoquée : un
     * second clic sur « Remplir » annule le premier plutôt que de laisser deux
     * promesses vivantes sur la même page.
     */
    ouvrir({ tabId, id, genre, origine }) {
      balayer();
      for (const [jeton, autorisation] of parJeton) {
        if (autorisation.tabId === tabId) parJeton.delete(jeton);
      }
      const jeton = tirage();
      parJeton.set(jeton, {
        tabId,
        id,
        genre,
        origine,
        expire: horloge() + vie,
        servie: false,
        echec: null,
        annotation: {},
      });
      return jeton;
    },

    /**
     * Un cadre réclame : cette autorisation le couvre-t-elle ?
     *
     * `tabId` et `origine` doivent venir de `sender`, c'est-à-dire du
     * navigateur. Passer ici une valeur que le message revendique viderait tout
     * ce fichier de son sens.
     *
     * Marque l'autorisation servie dès qu'elle passe : la réclamation suivante,
     * avec le même jeton, sera refusée. Le refus est rendu **avant** toute
     * interrogation de l'agent, de sorte qu'une réclamation illégitime ne
     * produit aucun trafic vers le coffre.
     *
     * @returns {{ok: true, autorisation: {tabId: unknown, id: string, genre: string, origine: string}}
     *           | {ok: false, motif: string}}
     */
    servir({ jeton, tabId, origine, id, genre }) {
      const autorisation = typeof jeton === "string" ? parJeton.get(jeton) : undefined;
      if (autorisation === undefined) return { ok: false, motif: MOTIFS.inconnue };
      if (autorisation.servie) return { ok: false, motif: MOTIFS.dejaServie };
      if (autorisation.expire <= horloge()) {
        parJeton.delete(jeton);
        return { ok: false, motif: MOTIFS.expiree };
      }
      if (tabId === undefined || tabId === null || autorisation.tabId !== tabId) {
        return { ok: false, motif: MOTIFS.autreOnglet };
      }
      if (typeof origine !== "string" || origine.length === 0 || autorisation.origine !== origine) {
        return { ok: false, motif: MOTIFS.autreOrigine };
      }
      if (autorisation.id !== id) return { ok: false, motif: MOTIFS.autreEntree };
      if (autorisation.genre !== genre) return { ok: false, motif: MOTIFS.autreGenre };

      autorisation.servie = true;
      return {
        ok: true,
        autorisation: Object.freeze({
          tabId: autorisation.tabId,
          id: autorisation.id,
          genre: autorisation.genre,
          origine: autorisation.origine,
        }),
      };
    },

    /** Cette autorisation a-t-elle été servie ? */
    servie(jeton) {
      return parJeton.get(jeton)?.servie === true;
    },

    /**
     * Note pourquoi la réclamation n'a rien pu donner.
     *
     * Un **code**, jamais une valeur : c'est ce code que la fenêtre traduira en
     * français, et c'est la raison pour laquelle le cadre n'a pas besoin de le
     * connaître.
     */
    noterEchec(jeton, code) {
      const autorisation = parJeton.get(jeton);
      if (autorisation !== undefined) autorisation.echec = typeof code === "string" ? code : null;
    },

    /** Code d'échec noté, ou `null`. */
    echec(jeton) {
      return parJeton.get(jeton)?.echec ?? null;
    },

    /** Range une miette non secrète que la fenêtre attend (secondes d'un code TOTP). */
    annoter(jeton, annotation) {
      const autorisation = parJeton.get(jeton);
      if (autorisation !== undefined) {
        autorisation.annotation = { ...autorisation.annotation, ...annotation };
      }
    },

    /** Annotations rangées pour ce jeton. */
    annotation(jeton) {
      return { ...(parJeton.get(jeton)?.annotation ?? {}) };
    },

    /** Révoque une autorisation. Appelé quoi qu'il arrive à la fin d'un remplissage. */
    revoquer(jeton) {
      parJeton.delete(jeton);
    },

    /** Nombre d'autorisations vivantes. Sert aux tests à vérifier que rien ne traîne. */
    taille() {
      return parJeton.size;
    },
  };
}
