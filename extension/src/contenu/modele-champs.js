/*
 * Détection des champs d'un formulaire de connexion.
 *
 * Script **classique**, chargé avant `contenu.js` dans le même monde isolé : les
 * scripts de contenu ne peuvent pas être des modules ES, et plutôt que de
 * dupliquer ce code ou d'ajouter un empaqueteur, les deux fichiers partagent la
 * portée globale du monde isolé. `globalThis.SidVaultModeleChamps` est le seul
 * nom qu'il y publie.
 *
 * Le fichier est coupé en deux moitiés, et cette coupure est ce qui le rend
 * testable :
 *
 *  - **la moitié pure** (`classer`, `choisirCibles`) ne connaît que des
 *    descripteurs, c'est-à-dire des objets plats. Elle est exercée hors
 *    navigateur par `tests/champs.test.js`, sur des descripteurs relevés sur de
 *    vrais formulaires ;
 *  - **la moitié DOM** (`decrire`, `collecter`) ne fait que remplir ces
 *    descripteurs depuis de vrais éléments. Elle ne se vérifie que dans un
 *    navigateur, et c'est dit comme tel dans docs/extension.md.
 *
 * docs/design.md §6.4 le dit sans détour : cette partie ne sera jamais
 * « terminée ». Connexions en deux étapes, champs reconstruits par un cadriciel,
 * formulaires injectés — c'est là que se concentrera la maintenance.
 */

globalThis.SidVaultModeleChamps = (function () {
  "use strict";

  /** Rôles reconnus. */
  const ROLES = Object.freeze({
    aucun: "aucun",
    identifiant: "identifiant",
    motDePasseCourant: "mot-de-passe-courant",
    motDePasseNouveau: "mot-de-passe-nouveau",
    codeUnique: "code-unique",
  });

  /**
   * Formes que peut prendre un formulaire reconnu.
   *
   * `nouveauMotDePasse` couvre l'inscription **et** le changement de mot de
   * passe : les deux portent un champ de nouveau mot de passe et souvent sa
   * confirmation, et ce qu'il faut en faire est le même.
   */
  const MODES = Object.freeze({
    aucun: "aucun",
    connexion: "connexion",
    nouveauMotDePasse: "nouveau-mot-de-passe",
    deuxEtapes: "deux-etapes",
    motDePasseSeul: "mot-de-passe-seul",
  });

  /** Types d'`input` qui ne portent jamais d'identifiant ni de mot de passe. */
  const TYPES_INERTES = new Set([
    "hidden",
    "submit",
    "button",
    "reset",
    "image",
    "file",
    "checkbox",
    "radio",
    "range",
    "color",
    "date",
    "datetime-local",
    "month",
    "week",
    "time",
  ]);

  /*
   * Motifs textuels. Ils sont cherchés dans une chaîne réunissant `name`, `id`,
   * `placeholder`, l'étiquette et `title`, séparateurs remplacés par des espaces
   * — de sorte que `login_email`, `login-email` et `loginEmail` se lisent tous
   * de la même façon.
   */
  const MOTIF_CODE_UNIQUE =
    /\b(otp|totp|mfa|2fa|one time|onetime|sms code|code sms|verification code|code de verification|code de securite|code de confirmation|authcode|auth code|securitycode|passcode|jeton)\b/;

  /*
   * `acct`, `usr` et `uname` ne sont pas des inventions : ce sont les noms que
   * portent de vrais formulaires. Hacker News, par exemple, n'a qu'un
   * `name="acct"` — sans `autocomplete`, sans `placeholder`, sans `<label>`,
   * l'étiquette visible étant une cellule de tableau voisine. Un premier jet de
   * ce motif ne le reconnaissait pas, ce qui a été trouvé en relevant les champs
   * de vrais sites plutôt qu'en imaginant lesquels ils portent.
   */
  const MOTIF_IDENTIFIANT =
    /\b(user|username|userid|user name|usr|uname|utilisateur|identifiant|identifier|ident|login|log in|logon|signin|sign in|signon|email|e mail|emailaddress|mail|courriel|adresse electronique|account|acct|compte|pseudo|pseudonyme|nickname|member|membre|loginfmt|j username|ap email)\b/;

  /*
   * Vetos. Un champ qui les porte n'est jamais un identifiant, même s'il porte
   * aussi un motif d'identifiant : `newsletter_email` sur une page de connexion
   * est une inscription à une lettre d'information, et le remplir avec le nom
   * d'utilisateur du site est au mieux inutile.
   */
  const MOTIF_VETO_IDENTIFIANT =
    /\b(search|recherche|rechercher|query|keyword|mot cle|coupon|promo|captcha|newsletter|abonnement|subscribe|comment|commentaire|objet|subject|adresse postale|postal|zip|code postal|ville|city|pays|country|siret|iban|carte)\b/;

  /*
   * Le « 2 » de `password2` compte, mais **seulement** collé à un mot qui parle
   * de mot de passe. Un premier jet acceptait un `2` isolé et prenait donc
   * `zz2`, `champ2` ou `etape2` pour une confirmation — la normalisation insérant
   * une espace entre lettre et chiffre, tout nom finissant par 2 en portait un.
   */
  const MOTIF_NOUVEAU_MOT_DE_PASSE =
    /\b(new|nouveau|nouvelle|creer|choisir|confirm|confirmer|confirmation|retype|repeat|repeter|verify|verifier|again|encore|(?:pass|password|passwd|pwd|mdp) 2)\b/;

  const MOTIF_CONFIRMATION =
    /\b(confirm|confirmer|confirmation|retype|repeat|repeter|verify|verifier|again|encore|(?:pass|password|passwd|pwd|mdp) 2)\b/;

  const MOTIF_MOT_DE_PASSE_ACTUEL = /\b(current|courant|actuel|actuelle|old|ancien|ancienne|existing)\b/;

  /* ---------------------------------------------------------------- *
   * Moitié pure
   * ---------------------------------------------------------------- */

  /**
   * Réunit les indices textuels d'un descripteur en une chaîne comparable.
   *
   * Les accents sont retirés (`identifiantÉlectronique` → `identifiant
   * electronique`), les transitions minuscule→majuscule et lettre→chiffre
   * deviennent des espaces (`loginEmail` → `login email`, `password2` →
   * `password 2`), pour qu'un seul motif couvre les conventions de nommage que
   * produisent les sites réels. La transition chiffre→lettre est laissée intacte,
   * sans quoi `2fa` deviendrait `2 fa` et cesserait d'être reconnu.
   */
  function texteIndicatif(d) {
    const morceaux = [d.nom, d.identifiant, d.placeholder, d.etiquette, d.titre, d.autocomplete];
    const brut = morceaux.filter((m) => typeof m === "string" && m.length > 0).join(" ");
    return brut
      .normalize("NFD")
      .replace(/\p{Diacritic}/gu, "")
      .replace(/([a-z])([A-Z])/g, "$1 $2")
      .replace(/([a-zA-Z])([0-9])/g, "$1 $2")
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, " ")
      .replace(/\s+/g, " ")
      .trim();
  }

  /** Jetons de l'attribut `autocomplete`, `on` et `off` mis de côté. */
  function jetonsAutocomplete(d) {
    if (typeof d.autocomplete !== "string") return [];
    return d.autocomplete
      .toLowerCase()
      .split(/\s+/)
      .filter((j) => j.length > 0 && j !== "on" && j !== "off");
  }

  function verdict(role, score, d, source, confirmation, possibleIdentifiant) {
    return {
      role,
      score,
      indice: typeof d.indice === "number" ? d.indice : -1,
      source,
      confirmation: confirmation === true,
      possibleIdentifiant: possibleIdentifiant === true,
    };
  }

  /**
   * Rôle d'un champ, et la force de cette conviction.
   *
   * Par fiabilité décroissante, comme le prescrit docs/design.md §6.4 :
   * l'attribut `autocomplete` normalisé, puis le type d'`input`, puis les motifs
   * textuels. Le score n'a pas d'unité : il ne sert qu'à départager deux champs
   * candidats au même rôle dans le même formulaire.
   *
   * @returns {{role: string, score: number, indice: number, source: string, confirmation: boolean}}
   */
  function classer(descripteur) {
    // Total sur n'importe quelle entrée : ce qui arrive ici vient d'un parcours
    // de DOM, et un DOM n'est pas une source dont on choisit la forme.
    const d = descripteur !== null && typeof descripteur === "object" ? descripteur : {};
    const nul = verdict(ROLES.aucun, 0, d, "inerte", false);

    if (d.balise !== "input") return nul;
    const type = typeof d.type === "string" ? d.type.toLowerCase() : "text";
    if (TYPES_INERTES.has(type)) return nul;

    // Un champ désactivé, en lecture seule ou invisible n'est jamais rempli.
    // C'est aussi la défense contre le formulaire invisible qu'une page pose
    // pour se faire remplir en douce (docs/design.md §6.3) : même sur geste
    // utilisateur, on ne remplit pas ce que l'utilisateur ne voit pas.
    if (d.interactif === false || d.visible === false) return nul;

    const jetons = jetonsAutocomplete(d);
    const texte = texteIndicatif(d);
    const estConfirmation = MOTIF_CONFIRMATION.test(texte);

    // 1. `autocomplete` : la seule source normalisée par une spécification.
    if (jetons.includes("current-password")) {
      return verdict(ROLES.motDePasseCourant, 100, d, "autocomplete", estConfirmation);
    }
    if (jetons.includes("new-password")) {
      return verdict(ROLES.motDePasseNouveau, 100, d, "autocomplete", estConfirmation);
    }
    if (jetons.includes("one-time-code")) {
      return verdict(ROLES.codeUnique, 100, d, "autocomplete", false);
    }
    if (jetons.includes("username") || jetons.includes("email")) {
      // Un veto textuel l'emporte même sur `autocomplete` : un champ
      // `autocomplete="email"` nommé `newsletter` est bien un courriel, mais pas
      // celui du compte.
      if (MOTIF_VETO_IDENTIFIANT.test(texte)) return nul;
      return verdict(ROLES.identifiant, 95, d, "autocomplete", false);
    }

    // 2. Type d'`input`.
    if (type === "password") {
      if (MOTIF_MOT_DE_PASSE_ACTUEL.test(texte)) {
        return verdict(ROLES.motDePasseCourant, 85, d, "type+texte", estConfirmation);
      }
      if (MOTIF_NOUVEAU_MOT_DE_PASSE.test(texte)) {
        return verdict(ROLES.motDePasseNouveau, 80, d, "type+texte", estConfirmation);
      }
      return verdict(ROLES.motDePasseCourant, 75, d, "type", false);
    }

    if (type === "search") return nul;

    // Un code à usage unique se reconnaît au texte, et se confirme par un champ
    // court en saisie numérique. Il est cherché **avant** l'identifiant : un
    // champ nommé `code` ne doit pas devenir le nom d'utilisateur.
    if (MOTIF_CODE_UNIQUE.test(texte)) {
      return verdict(ROLES.codeUnique, 70, d, "texte", false);
    }
    const court = typeof d.maxlength === "number" && d.maxlength > 0 && d.maxlength <= 8;
    if (court && (d.inputmode === "numeric" || type === "number")) {
      return verdict(ROLES.codeUnique, 45, d, "forme", false);
    }

    if (MOTIF_VETO_IDENTIFIANT.test(texte)) return nul;

    if (type === "email") {
      return verdict(ROLES.identifiant, 70, d, "type", false);
    }

    if (type === "text" || type === "tel" || type === "url" || type === "number") {
      if (MOTIF_IDENTIFIANT.test(texte)) {
        return verdict(ROLES.identifiant, 60, d, "texte", false);
      }
      // `type="tel"` sur un formulaire de connexion est souvent l'identifiant
      // (connexion par numéro de mobile), mais la conviction est faible et ne
      // gagnera jamais contre un champ mieux nommé.
      if (type === "tel") {
        return verdict(ROLES.identifiant, 30, d, "type-faible", false);
      }
      // Rien n'a désigné ce champ, mais il pourrait servir de dernier recours :
      // `choisirCibles` s'en sert si, et seulement si, un mot de passe a été
      // identifié avec certitude dans le même formulaire et qu'aucun identifiant
      // n'a été trouvé. Il n'est jamais un identifiant à lui seul.
      return verdict(ROLES.aucun, 0, d, "voisinage-possible", false, true);
    }

    return nul;
  }

  /**
   * Choisit les champs à remplir.
   *
   * Les champs sont d'abord regroupés par formulaire : sur une page qui porte à
   * la fois une connexion et une inscription — cas très courant — remplir le nom
   * d'utilisateur de l'une et le mot de passe de l'autre produirait deux champs
   * remplis et aucune connexion.
   *
   * @param {Array<object>} descripteurs
   * @returns {{mode: string, identifiant: number|null, motDePasse: number|null,
   *            nouveauMotDePasse: number|null, confirmation: number|null,
   *            codeUnique: number|null, formulaire: string|null,
   *            classements: Array<object>}}
   */
  function choisirCibles(descripteurs) {
    const liste = Array.isArray(descripteurs) ? descripteurs : [];
    const classements = liste.map((d) => classer(d));

    /** @type {Map<string, {cle: string, premierIndice: number, identifiant: object|null, motsDePasse: Array<object>, code: object|null}>} */
    const groupes = new Map();
    for (let i = 0; i < liste.length; i += 1) {
      const c = classements[i];
      if (c.role === ROLES.aucun) continue;
      const cle = typeof liste[i].formulaire === "string" ? liste[i].formulaire : "";
      if (!groupes.has(cle)) {
        groupes.set(cle, {
          cle,
          premierIndice: i,
          identifiant: null,
          motsDePasse: [],
          code: null,
        });
      }
      const g = groupes.get(cle);
      if (c.role === ROLES.identifiant) {
        g.identifiant = mieux(g.identifiant, c);
      } else if (c.role === ROLES.codeUnique) {
        g.code = mieux(g.code, c);
      } else {
        g.motsDePasse.push(c);
      }
    }

    const retenu = meilleurGroupe([...groupes.values()]);
    if (retenu === null) return aucuneCible(classements);

    const cibles = repartirMotsDePasse(retenu.motsDePasse);

    /*
     * Dernier recours, et **seulement** celui-là : un formulaire qui porte un
     * mot de passe reconnu mais aucun identifiant reconnu. Le champ retenu est
     * alors le dernier champ de saisie libre, visible, non veto, qui **précède**
     * le mot de passe dans le même formulaire.
     *
     * Cette règle existe parce que de vrais formulaires n'offrent rien d'autre :
     * `name="acct"` sans étiquette, sans `autocomplete`, l'intitulé visible
     * n'étant qu'un texte voisin. C'est la « proximité » du dernier rang de
     * docs/design.md §6.4, réduite à sa forme la plus sûre — jamais un
     * identifiant sans mot de passe pour l'ancrer, jamais un champ situé après
     * le mot de passe, jamais un champ d'un autre formulaire.
     */
    let identifiant = retenu.identifiant;
    if (identifiant === null && cibles.principal !== null) {
      for (let i = cibles.principal.indice - 1; i >= 0; i -= 1) {
        const d = liste[i];
        const c = classements[i];
        if (!c.possibleIdentifiant) continue;
        if ((typeof d.formulaire === "string" ? d.formulaire : "") !== retenu.cle) continue;
        identifiant = { indice: i, score: 20, role: ROLES.identifiant, source: "voisinage" };
        break;
      }
    }

    let mode;
    if (cibles.principal === null) {
      mode = identifiant !== null ? MODES.deuxEtapes : MODES.aucun;
    } else if (cibles.nouveauEnJeu) {
      mode = MODES.nouveauMotDePasse;
    } else if (identifiant === null) {
      mode = MODES.motDePasseSeul;
    } else {
      mode = MODES.connexion;
    }

    if (mode === MODES.aucun) return aucuneCible(classements);

    return {
      mode,
      identifiant: identifiant?.indice ?? null,
      motDePasse: cibles.principal?.indice ?? null,
      /*
       * Le champ où écrire un mot de passe **neuf**, qui n'est pas celui que
       * `motDePasse` désigne dès qu'un formulaire demande les deux.
       *
       * `motDePasse` est ce qu'on remplit **depuis le coffre**, donc le mot de
       * passe actuel quand il en existe un (voir `repartirMotsDePasse`) ; sur un
       * changement de mot de passe — que `MODES.nouveauMotDePasse` couvre au
       * même titre qu'une inscription — les deux champs sont distincts, et
       * suggérer un mot de passe fort dans « actuel » écrirait l'aléa au mauvais
       * endroit en laissant « nouveau » vide. Hors de ce mode il n'y a aucun
       * mot de passe neuf à écrire, et ce champ vaut `null` comme
       * `confirmation`.
       */
      nouveauMotDePasse:
        mode === MODES.nouveauMotDePasse ? (cibles.nouveau?.indice ?? null) : null,
      confirmation: mode === MODES.nouveauMotDePasse ? (cibles.confirmation?.indice ?? null) : null,
      codeUnique: retenu.code?.indice ?? null,
      formulaire: retenu.cle,
      classements,
    };
  }

  function aucuneCible(classements) {
    return {
      mode: MODES.aucun,
      identifiant: null,
      motDePasse: null,
      nouveauMotDePasse: null,
      confirmation: null,
      codeUnique: null,
      formulaire: null,
      classements,
    };
  }

  /**
   * Départage les champs de mot de passe d'un même formulaire.
   *
   * Un formulaire de changement de mot de passe en porte trois — l'actuel, le
   * nouveau, sa confirmation — et c'est **l'actuel** qu'il faut remplir depuis le
   * coffre. Un formulaire d'inscription n'en porte que des nouveaux, et c'est
   * alors le premier non-confirmation qui reçoit la valeur.
   *
   * D'où deux champs distincts en sortie, et non un seul : `principal` est ce
   * qu'on remplit depuis le coffre, `nouveau` est ce qu'on propose de tirer au
   * sort. Sur une inscription les deux se confondent ; sur un changement, non.
   */
  function repartirMotsDePasse(motsDePasse) {
    if (motsDePasse.length === 0) {
      return { principal: null, nouveau: null, confirmation: null, nouveauEnJeu: false };
    }

    const confirmation = motsDePasse.find((c) => c.confirmation) ?? null;
    const principaux = motsDePasse.filter((c) => !c.confirmation);
    const courants = principaux.filter((c) => c.role === ROLES.motDePasseCourant);

    const principal =
      (courants.length > 0 ? courants : principaux).reduce(
        (acc, c) => (acc === null || c.score > acc.score ? c : acc),
        null,
      ) ?? confirmation;

    // Un nouveau mot de passe est « en jeu » dès qu'un champ du formulaire en
    // demande un, confirmation comprise : c'est ce qui distingue une connexion
    // d'une inscription ou d'un changement.
    const nouveauEnJeu =
      confirmation !== null || motsDePasse.some((c) => c.role === ROLES.motDePasseNouveau);

    /*
     * Où écrire un mot de passe neuf, dans l'ordre :
     *
     *  1. le premier champ non-confirmation que sa classification désigne
     *     comme neuf — le cas net du changement de mot de passe, où « actuel »
     *     et « nouveau » sont tous deux reconnus ;
     *  2. à défaut, le premier champ non-confirmation qui n'est pas celui
     *     rempli depuis le coffre. Un formulaire actuel/nouveau/confirmer dont
     *     le champ « nouveau » ne porte aucun indice textuel retombe ici : il
     *     est classé « courant » par défaut de mieux, mais il reste le seul
     *     autre champ du formulaire ;
     *  3. à défaut encore, `principal` lui-même — une inscription ordinaire,
     *     où le champ à remplir et le champ à tirer sont le même, et où le
     *     comportement ne doit pas changer.
     */
    const nouveau =
      principaux.find((c) => c.role === ROLES.motDePasseNouveau) ??
      principaux.find((c) => c !== principal) ??
      (principaux.includes(principal) ? principal : null);

    return { principal, nouveau, confirmation, nouveauEnJeu };
  }

  /** Le meilleur des deux classements, le premier rencontré gagnant à égalité. */
  function mieux(actuel, candidat) {
    if (actuel === null) return candidat;
    return candidat.score > actuel.score ? candidat : actuel;
  }

  /**
   * Ordonne les groupes.
   *
   * Un groupe porteur d'un mot de passe courant l'emporte sur un groupe de
   * nouveau mot de passe, qui l'emporte sur un groupe sans mot de passe. La
   * présence d'un identifiant ajoute un rang. À égalité, l'ordre du document
   * tranche.
   */
  function meilleurGroupe(groupes) {
    let retenu = null;
    let meilleurRang = 0;
    for (const g of groupes) {
      let rang = 0;
      if (g.motsDePasse.some((c) => c.role === ROLES.motDePasseCourant && !c.confirmation)) rang = 4;
      else if (g.motsDePasse.length > 0) rang = 2;
      else if (g.identifiant !== null) rang = 1;
      if (rang === 0) continue;
      if (g.identifiant !== null && rang >= 2) rang += 1;
      if (rang > meilleurRang) {
        retenu = g;
        meilleurRang = rang;
      } else if (rang === meilleurRang && retenu !== null && g.premierIndice < retenu.premierIndice) {
        retenu = g;
      }
    }
    return retenu;
  }

  /* ---------------------------------------------------------------- *
   * Moitié DOM
   * ---------------------------------------------------------------- */

  /** Un élément occupe-t-il une place visible à l'écran ? */
  function estVisible(element) {
    const rect = element.getBoundingClientRect();
    if (rect.width < 8 || rect.height < 8) return false;
    const fenetre = element.ownerDocument.defaultView;
    if (!fenetre) return false;
    const style = fenetre.getComputedStyle(element);
    if (style.visibility === "hidden" || style.visibility === "collapse") return false;
    if (style.display === "none") return false;
    if (Number.parseFloat(style.opacity || "1") < 0.05) return false;
    return true;
  }

  /**
   * Texte d'étiquette associé à un champ.
   *
   * `aria-label`, puis le `<label for>` correspondant, puis un `<label>`
   * englobant. Le texte est tronqué : une étiquette peut être un paragraphe
   * entier, et seul son début renseigne.
   */
  function etiquetteDe(element) {
    const aria = element.getAttribute("aria-label");
    if (aria) return aria.slice(0, 120);

    const racine = element.getRootNode();
    const id = element.getAttribute("id");
    if (id && typeof racine.querySelector === "function") {
      // `CSS.escape` : un `id` réel peut contenir des caractères que le
      // sélecteur interpréterait (`user.name`, `login[email]`).
      try {
        const etiquette = racine.querySelector(`label[for="${CSS.escape(id)}"]`);
        if (etiquette) return (etiquette.textContent || "").trim().slice(0, 120);
      } catch {
        /* sélecteur inutilisable : on continue sans étiquette */
      }
    }

    const englobant = element.closest("label");
    if (englobant) return (englobant.textContent || "").trim().slice(0, 120);
    return "";
  }

  /** Descripteur plat d'un élément de formulaire. */
  function decrire(element, indice) {
    const type = (element.getAttribute("type") || element.type || "text").toLowerCase();
    return {
      balise: element.tagName.toLowerCase(),
      type,
      autocomplete: element.getAttribute("autocomplete") || "",
      nom: element.getAttribute("name") || "",
      identifiant: element.getAttribute("id") || "",
      placeholder: element.getAttribute("placeholder") || "",
      etiquette: etiquetteDe(element),
      titre: element.getAttribute("title") || "",
      inputmode: (element.getAttribute("inputmode") || "").toLowerCase(),
      maxlength: element.hasAttribute("maxlength")
        ? Number.parseInt(element.getAttribute("maxlength"), 10)
        : -1,
      visible: estVisible(element),
      interactif: !element.disabled && !element.readOnly,
      formulaire: cleDeFormulaire(element),
      indice,
    };
  }

  /**
   * Clé du formulaire d'un champ.
   *
   * Les champs hors de tout `<form>` — cas majoritaire dans les applications
   * monopage — partagent la clé `"sans-formulaire"`. C'est approximatif et
   * assumé : sans balise `<form>`, il n'existe aucun regroupement fiable, et
   * inventer une heuristique de proximité visuelle produirait des regroupements
   * qu'aucun test ne saurait fixer.
   */
  function cleDeFormulaire(element) {
    const form = element.form;
    if (!form) return "sans-formulaire";
    const id = form.getAttribute("id");
    if (id) return `f:${id}`;
    const nom = form.getAttribute("name");
    if (nom) return `n:${nom}`;
    const tous = element.ownerDocument.forms;
    for (let i = 0; i < tous.length; i += 1) {
      if (tous[i] === form) return `i:${i}`;
    }
    return "sans-formulaire";
  }

  /**
   * Relève les champs d'une racine, Shadow DOM ouvert compris.
   *
   * Les racines fantômes **fermées** sont inaccessibles par construction : un
   * script de contenu n'a aucun moyen d'y entrer. C'est une limite du
   * navigateur, pas de ce code, et elle est nommée dans docs/extension.md plutôt
   * que passée sous silence.
   */
  function collecter(racine) {
    const elements = [];
    const descripteurs = [];
    const aVisiter = [racine];
    let racinesVisitees = 0;

    while (aVisiter.length > 0 && racinesVisitees < 200 && descripteurs.length < 200) {
      const noeud = aVisiter.shift();
      racinesVisitees += 1;
      let tous;
      try {
        tous = noeud.querySelectorAll("*");
      } catch {
        continue;
      }
      for (const el of tous) {
        if (el.shadowRoot) aVisiter.push(el.shadowRoot);
        if (!el.tagName || el.tagName.toLowerCase() !== "input") continue;
        if (descripteurs.length >= 200) break;
        let d;
        try {
          d = decrire(el, descripteurs.length);
        } catch {
          continue;
        }
        descripteurs.push(d);
        elements.push(el);
      }
    }

    return { descripteurs, elements };
  }

  return { ROLES, MODES, classer, choisirCibles, texteIndicatif, decrire, collecter };
})();
