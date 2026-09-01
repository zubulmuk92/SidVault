/*
 * Propositions d'enregistrement en attente : ce que l'utilisateur vient de
 * saisir, pour quelle origine, et pour combien de temps encore.
 *
 * **Pourquoi ce registre existe.** Le script de contenu relevait les champs
 * pendant l'événement `submit` — ce qui marchait — puis remettait l'invite à un
 * tour de boucle plus tard. Sur une connexion ordinaire, la page a déjà navigué à
 * cet instant : le script de contenu est détruit, et l'invite meurt avec lui. Le
 * propriétaire du coffre n'avait donc jamais l'occasion d'enregistrer un mot de
 * passe, ce qu'il a rapporté après sa première connexion réelle.
 *
 * On ne corrige pas cela en allant plus vite. Une navigation ne se bloque pas de
 * façon fiable, et tenter de la bloquer serait pire que le défaut. Ce qui doit
 * survivre à la page, c'est **l'observation** : le script de contenu la confie au
 * service worker dans la portée de l'événement, et le service worker, qui ne
 * navigue pas, ramène l'invite sur la page qui suit.
 *
 * ┌────────────────────────────────────────────────────────────────────────┐
 * │ Ce registre porte un mot de passe **en clair**. C'est le seul endroit  │
 * │ de l'extension qui en retienne un plus longtemps qu'un appel de        │
 * │ fonction, et tout ce fichier consiste à borner ce fait.                │
 * └────────────────────────────────────────────────────────────────────────┘
 *
 * Les bornes, et pourquoi chacune :
 *
 *  - **En mémoire, jamais `chrome.storage`, jamais le disque.** Un
 *    `chrome.storage.local` déposerait ce mot de passe dans le profil de
 *    l'extension, en clair, sur le disque — c'est-à-dire exactement ce que ce
 *    projet refuse de faire, et l'extension ne demande d'ailleurs pas la
 *    permission `storage` (docs/extension.md §4). Un `Map` de module disparaît
 *    avec le service worker ;
 *  - **une seule proposition par onglet.** Le `Map` est indexé par onglet : une
 *    nouvelle saisie remplace la précédente au lieu de s'accumuler à côté d'elle.
 *    Rien ne peut donc grandir, et une page qui déclencherait la capture en
 *    boucle n'obtient pas une file de mots de passe ;
 *  - **une échéance courte et ferme** : `VIE_PROPOSITION`. Elle est fixée au
 *    dépôt et **n'est jamais repoussée** — ni par une confirmation, ni par une
 *    navigation, ni par l'affichage de l'invite. Une échéance qu'un événement
 *    répété prolongerait ne serait pas une borne ;
 *  - **effacée dès qu'elle a servi**, dès que l'utilisateur refuse l'invite, et
 *    dès que l'onglet se ferme (`service.js` tient ces trois fils) ;
 *  - **effacée par un minuteur**, en plus du contrôle d'échéance fait à chaque
 *    lecture. Le contrôle de lecture suffit à garantir qu'une proposition périmée
 *    ne **sert** à rien ; il ne suffit pas à garantir qu'elle ne **reste** pas en
 *    mémoire, et c'est le minuteur qui s'en charge.
 *
 * **Rien ne persiste pour survivre à l'arrêt du service worker, et c'est
 * délibéré.** Un service worker de Manifest V3 est tué dès qu'il est inactif ; la
 * proposition en attente meurt alors avec lui, et l'invite ne revient pas. C'est
 * le bon échec : le propriétaire enregistre son mot de passe à la main dans la
 * fenêtre SidVault, ce qui lui coûte une minute. Rendre l'invite résistante à cet
 * arrêt exigerait d'écrire le mot de passe quelque part, donc de le poser sur le
 * disque, et aucune commodité ne vaut ce prix.
 *
 * Un dernier point, dit plutôt que passé sous silence : JavaScript n'offre aucun
 * moyen d'effacer le contenu d'une chaîne de caractères. Ce qui est borné ici est
 * la durée pendant laquelle une **référence** est tenue, jamais la présence des
 * octets dans le tas du processus. C'est une raison de plus pour que la durée soit
 * courte, et une raison de plus pour que rien ne soit écrit ailleurs.
 */

/**
 * Durée de vie d'une proposition en attente, en millisecondes.
 *
 * **Quatre-vingt-dix secondes**, et le nombre se justifie des deux côtés.
 *
 * Ce qu'il faut couvrir : la soumission du formulaire, la chaîne de redirections
 * d'une connexion — `accounts.exemple.fr` puis un fournisseur d'identité puis
 * `app.exemple.fr` n'est pas un cas tordu, c'est le cas courant —, le chargement
 * de la page d'arrivée, puis le temps que le propriétaire lise l'invite, corrige
 * éventuellement le nom d'utilisateur, et clique. Les premières étapes se comptent
 * en secondes ; la dernière est humaine, et une invite qui expire sous les yeux de
 * celui qui la lit ne vaut pas mieux qu'une invite absente.
 *
 * Ce qui l'empêche d'être plus long : ce mot de passe est en clair, et il est
 * retenu dans un contexte qui **survit à la page**. Le tampon de saisie du script
 * de contenu, lui, était borné à deux minutes mais mourait de toute façon avec son
 * document — sa borne réelle était la vie de la page. Celle-ci est la seule borne
 * qui existe. Elle doit donc être strictement plus courte que l'ancienne, et elle
 * l'est : le script de contenu ne retient désormais plus rien du tout entre deux
 * événements (`contenu.js`), et cette valeur-ci est la seule qui compte.
 */
export const VIE_PROPOSITION = 90_000;

/**
 * Crée un journal des propositions en attente.
 *
 * L'horloge et la durée sont injectables pour que les tests fassent expirer une
 * proposition sans attendre, et pour rien d'autre : `service.js` laisse les deux
 * par défaut.
 *
 * @param {{horloge?: () => number, vie?: number}} options
 */
export function creerJournalDesPropositions(options = {}) {
  const horloge = options.horloge ?? (() => Date.now());
  const vie = options.vie ?? VIE_PROPOSITION;

  /**
   * Estimation grossière de force, en 0 (très faible) à 4 (très fort) — bits
   * d'entropie approximatifs, seuil par seuil. Même construction que
   * `sidvault-ui` (`crates/sidvault-ui/ui/app.js`, `calculerForce`) : une
   * heuristique locale, pas un calcul d'entropie réel — elle mesure une
   * taille d'espace de recherche, pas la présence d'un mot du dictionnaire.
   *
   * Vit ici, et nulle part ailleurs dans l'extension : `apercu()` en rend le
   * résultat, jamais le mot de passe qui l'a produit. Un entier de 0 à 4 ne
   * permet de reconstruire aucun caractère de ce qu'il note.
   */
  function forceApproximative(motDePasse) {
    let bassin = 0;
    if (/[a-z]/.test(motDePasse)) bassin += 26;
    if (/[A-Z]/.test(motDePasse)) bassin += 26;
    if (/[0-9]/.test(motDePasse)) bassin += 10;
    if (/[^a-zA-Z0-9]/.test(motDePasse)) bassin += 33;
    const bits = motDePasse.length * Math.log2(Math.max(bassin, 2));
    const SEUILS = [28, 36, 60, 80];
    return SEUILS.filter((seuil) => bits >= seuil).length;
  }

  /**
   * @type {Map<unknown, {origine: string, identifiant: string, motDePasse: string,
   *                      provisoire: boolean, expire: number, minuteur: unknown}>}
   */
  const parOnglet = new Map();

  function desarmer(proposition) {
    if (proposition?.minuteur !== null && proposition?.minuteur !== undefined) {
      clearTimeout(proposition.minuteur);
      proposition.minuteur = null;
    }
  }

  function effacer(tabId) {
    const proposition = parOnglet.get(tabId);
    if (proposition === undefined) return false;
    desarmer(proposition);
    parOnglet.delete(tabId);
    return true;
  }

  /**
   * La proposition de cet onglet, si elle est encore dans son échéance.
   *
   * Une proposition périmée est effacée à la lecture plutôt que rendue : c'est ce
   * qui fait qu'aucun chemin de `service.js` ne peut se servir d'une proposition
   * dont le minuteur n'aurait pas encore couru.
   */
  function vivante(tabId) {
    const proposition = parOnglet.get(tabId);
    if (proposition === undefined) return null;
    if (proposition.expire <= horloge()) {
      effacer(tabId);
      return null;
    }
    return proposition;
  }

  return {
    /**
     * Range ce que l'utilisateur vient de saisir, pour cet onglet.
     *
     * Remplace ce qui s'y trouvait : un onglet, une proposition. L'échéance part
     * de cet instant, et rien ne la repoussera ensuite.
     *
     * `provisoire` marque une saisie confiée sur une **soumission molle**
     * présumée — un Entrée dans un champ, un clic sur un bouton — dont on ne sait
     * pas encore si elle en était une. Une proposition provisoire n'est jamais
     * présentée : elle attend `confirmer`, ou `retirer` l'emporte.
     *
     * @returns {boolean} vrai si quelque chose a été rangé.
     */
    deposer({ tabId, origine, identifiant, motDePasse, provisoire }) {
      if (tabId === undefined || tabId === null) return false;
      if (typeof origine !== "string" || origine.length === 0) return false;
      if (typeof motDePasse !== "string" || motDePasse.length === 0) return false;

      effacer(tabId);

      const proposition = {
        origine,
        identifiant: typeof identifiant === "string" ? identifiant : "",
        motDePasse,
        provisoire: provisoire === true,
        expire: horloge() + vie,
        minuteur: null,
      };
      // Le minuteur efface la proposition même si personne ne la relit. Il ne
      // maintient pas le service worker en vie — et si celui-ci s'arrête avant
      // l'échéance, la proposition disparaît plus tôt, ce qui est le bon sens de
      // l'erreur.
      proposition.minuteur = setTimeout(() => {
        proposition.minuteur = null;
        if (parOnglet.get(tabId) === proposition) parOnglet.delete(tabId);
      }, vie);
      parOnglet.set(tabId, proposition);
      return true;
    },

    /**
     * Promeut une saisie provisoire en proposition présentable.
     *
     * Ne touche **pas** l'échéance : la connexion a eu lieu au dépôt, pas ici.
     *
     * @returns {boolean} vrai si une proposition vivante a été promue.
     */
    confirmer(tabId) {
      const proposition = vivante(tabId);
      if (proposition === null) return false;
      proposition.provisoire = false;
      return true;
    },

    /**
     * Reprend une saisie **provisoire**, et elle seule.
     *
     * Appelé quand la soumission molle présumée n'en était pas une : le champ de
     * mot de passe est toujours là, donc rien n'a été soumis. Une proposition déjà
     * confirmée n'est pas touchée — sans cette condition, le contrôle différé
     * d'un clic sur un bouton effacerait la proposition qu'un `submit` bien réel,
     * arrivé entre-temps, vient de déposer.
     *
     * @returns {boolean} vrai si quelque chose a été repris.
     */
    retirer(tabId) {
      const proposition = vivante(tabId);
      if (proposition === null || !proposition.provisoire) return false;
      return effacer(tabId);
    },

    /**
     * De quoi afficher l'invite — **sans le mot de passe**.
     *
     * C'est ce que le cadre de premier niveau reçoit en réponse à sa réclamation.
     * L'origine rendue est celle où la saisie a eu lieu, jamais celle de la page
     * qui affiche l'invite : c'est tout l'objet de ce registre.
     *
     * `forceMotDePasse` (0 à 4) est la seule chose que ce mot de passe laisse
     * deviner ici : un entier qui ne permet de reconstruire aucun de ses
     * caractères, voir `forceApproximative` ci-dessus.
     *
     * @returns {{origine: string, identifiant: string, forceMotDePasse: number} | null}
     */
    apercu(tabId) {
      const proposition = vivante(tabId);
      if (proposition === null || proposition.provisoire) return null;
      return {
        origine: proposition.origine,
        identifiant: proposition.identifiant,
        forceMotDePasse: forceApproximative(proposition.motDePasse),
      };
    },

    /**
     * Ce qu'il faut pour écrire dans le coffre, mot de passe compris.
     *
     * **N'efface pas.** L'écriture peut échouer sur un coffre verrouillé, auquel
     * cas `service.js` demande la fenêtre de déverrouillage et invite à recommencer
     * — un effacement à la lecture rendrait ce second essai impossible. C'est
     * l'écriture réussie qui efface, et l'échéance qui borne le reste.
     *
     * @returns {{origine: string, identifiant: string, motDePasse: string} | null}
     */
    pourEcriture(tabId) {
      const proposition = vivante(tabId);
      if (proposition === null || proposition.provisoire) return null;
      return {
        origine: proposition.origine,
        identifiant: proposition.identifiant,
        motDePasse: proposition.motDePasse,
      };
    },

    /** Efface la proposition de cet onglet, quel que soit son état. */
    oublier(tabId) {
      return effacer(tabId);
    },

    /** Nombre de propositions vivantes. Sert aux tests à vérifier que rien ne traîne. */
    taille() {
      for (const tabId of [...parOnglet.keys()]) vivante(tabId);
      return parOnglet.size;
    },
  };
}
