/*
 * Calcul d'origine et sélection des candidats.
 *
 * **Ce module n'est pas une frontière de sécurité et ne prétend pas l'être.**
 * La décision qui compte est prise par l'agent, qui recalcule tout et qui seul
 * détient le coffre (docs/design.md §6.1). Ce qui est écrit ici sert à deux
 * choses : ne pas proposer à l'utilisateur un remplissage que l'agent refusera
 * de toute façon, et faire fonctionner le transport de démonstration. Un bug
 * ici produit une proposition inutile ou une proposition manquante — jamais un
 * secret livré à la mauvaise origine, ce qui est précisément la propriété que
 * l'architecture cherche à obtenir.
 *
 * L'origine ne vient **que** de l'URL rapportée par le navigateur pour
 * l'onglet, ou de l'URL du cadre rapportée par `sender.url`. Jamais de
 * `document.domain`, jamais du texte d'un lien, jamais d'un `postMessage`,
 * jamais d'un champ que le script de contenu aurait rempli lui-même
 * (docs/design.md §6.2 point 3).
 *
 * **Accordé sur `crates/sidvault-agent/src/origin.rs`, délibérément.** Ce module
 * a été relu contre ce fichier-là après son écriture, et quatre règles y ont été
 * reprises pour que l'extension ne propose pas ce que l'agent refusera :
 * l'égalité exacte de l'hôte, le port par défaut du schéma traité comme le même
 * port, le retrait d'un point final unique, et le refus d'une URL stockée sans
 * schéma explicite. Les écarts qui restent sont recensés dans
 * docs/extension.md §3, et aucun ne va dans le sens permissif.
 */

/** Motifs pour lesquels une page n'est pas remplissable. */
export const MOTIFS = Object.freeze({
  ok: "ok",
  adresseIndisponible: "adresse-indisponible",
  urlIllisible: "url-illisible",
  schemeInterne: "scheme-interne",
  schemeNonWeb: "scheme-non-web",
  httpRefuse: "http-refuse",
  sansHote: "sans-hote",
});

const TEXTES_MOTIF = Object.freeze({
  ok: "Origine acceptée.",
  // Distingué de « url-illisible » parce que la cause est tout autre, et que la
  // confondre a produit un message trompeur pendant les essais : le navigateur
  // ne livre l'adresse d'un onglet qu'à une extension qui a le droit d'y
  // toucher, et `activeTab` ne l'accorde que sur un geste de l'utilisateur.
  // Voir cette adresse manquer signifie donc « pas de droit sur cet onglet »,
  // ou « page interne du navigateur », jamais « adresse malformée ».
  "adresse-indisponible":
    "Le navigateur n'a pas communiqué l'adresse de cet onglet. C'est le cas des pages internes du navigateur, et de tout onglet ouvert autrement que par un geste sur l'icône de SidVault.",
  "url-illisible": "L'adresse de cet onglet n'est pas une URL exploitable.",
  "scheme-interne": "Page interne du navigateur : SidVault n'y remplit rien.",
  "scheme-non-web": "Cette adresse n'est pas une page web (fichier local, données embarquées, à propos…).",
  "http-refuse":
    "Connexion non chiffrée (http). SidVault ne remplit que sur https : un identifiant envoyé en clair est lisible par tout intermédiaire.",
  "sans-hote": "Cette adresse ne désigne aucun hôte.",
});

/** Texte français d'un motif. */
export function texteMotif(motif) {
  return TEXTES_MOTIF[motif] ?? "Origine refusée pour une raison non nommée.";
}

/**
 * Schémas internes des navigateurs Chromium, nommés à part pour que le message
 * affiché soit exact : sur `chrome://extensions`, dire « ce n'est pas une page
 * web » serait juste mais opaque.
 */
const SCHEMES_INTERNES = new Set([
  "chrome:",
  "chrome-extension:",
  "chrome-untrusted:",
  "chrome-search:",
  "devtools:",
  "edge:",
  "extension:",
  "moz-extension:",
  "about:",
]);

/**
 * Origine d'un onglet, à partir de l'URL que le navigateur en rapporte.
 *
 * @param {unknown} urlBrute URL de l'onglet, telle que `chrome.tabs` la donne.
 * @returns {{origine: string|null, remplissable: boolean, motif: string, hote: string|null}}
 */
export function origineDeLOnglet(urlBrute) {
  if (urlBrute === undefined || urlBrute === null || urlBrute === "") {
    return refus(MOTIFS.adresseIndisponible);
  }
  if (typeof urlBrute !== "string") {
    return refus(MOTIFS.urlIllisible);
  }

  let url;
  try {
    url = new URL(urlBrute);
  } catch {
    return refus(MOTIFS.urlIllisible);
  }

  if (SCHEMES_INTERNES.has(url.protocol)) {
    return refus(MOTIFS.schemeInterne);
  }

  // `view-source:https://…`, `blob:https://…`, `data:`, `file:`, `ftp:` : le
  // schéma n'est pas https, donc l'affaire est close avant même de regarder
  // l'hôte. `blob:` mérite d'être nommé : son origine est celle du document qui
  // a créé le blob, mais elle n'est pas lisible dans l'URL sans l'analyser à la
  // main, et une analyse à la main d'une URL contrôlable par la page est
  // exactement ce qu'il ne faut pas faire ici.
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    return refus(MOTIFS.schemeNonWeb);
  }

  if (url.hostname.length === 0) {
    return refus(MOTIFS.sansHote);
  }

  const origine = canoniser(url);
  const hote = hoteCanonique(url);

  if (url.protocol === "http:") {
    return { origine, remplissable: false, motif: MOTIFS.httpRefuse, hote };
  }

  return { origine, remplissable: true, motif: MOTIFS.ok, hote };
}

function refus(motif) {
  return { origine: null, remplissable: false, motif, hote: null };
}

/**
 * Hôte canonique : minuscules, punycode, sans point final.
 *
 * L'API URL fait déjà les minuscules et le punycode. Elle **conserve** en
 * revanche le point final : `https://exemple.fr.` a pour `hostname`
 * « exemple.fr. ». `sidvault_agent::origin` en retire un — forme absolue et
 * forme relative du même nom DNS — et ne pas faire de même ici rangerait dans
 * les voisines une entrée que l'agent, lui, remplirait volontiers.
 *
 * Un littéral IPv6 est laissé intact : ses crochets font partie de l'hôte, et il
 * n'y a pas de point final à y retirer.
 */
function hoteCanonique(url) {
  const hote = url.hostname;
  if (hote.startsWith("[")) return hote;
  return hote.endsWith(".") ? hote.slice(0, -1) : hote;
}

/**
 * Origine canonique : schéma, hôte, port s'il n'est pas celui du schéma.
 *
 * Reconstruite plutôt que lue dans `url.origin`, pour la seule raison du point
 * final ci-dessus. Tout le reste est identique à `url.origin` : aucun chemin,
 * aucune requête, aucun fragment, et les identifiants éventuels de l'URL
 * (`https://utilisateur:motdepasse@hote/`) en sont absents — ce dernier point
 * important, puisque `https://exemple.fr@malveillant.net` a pour hôte réel
 * `malveillant.net`, ce que l'API URL établit et que l'agent refuse d'analyser
 * lui-même.
 */
function canoniser(url) {
  const hote = hoteCanonique(url);
  return url.port ? `${url.protocol}//${hote}:${url.port}` : `${url.protocol}//${hote}`;
}

/**
 * Origine d'une URL stockée dans une entrée du coffre.
 *
 * **Un schéma explicite est exigé.** Une URL sans schéma — « exemple.fr », ce
 * que beaucoup d'imports produisent — rend `null`. Une version antérieure de
 * cette fonction la complétait en `https://`, ce qui semblait obligeant et
 * était en réalité nuisible : `sidvault_agent::origin::parse_stored_url_origin`
 * exige `schéma://autorité` et refuse « exemple.fr », de sorte que l'extension
 * aurait affiché un bouton « Remplir » que l'agent aurait refusé sans exception.
 * Un bouton qui échoue toujours est pire que pas de bouton. L'entrée apparaît
 * donc parmi les voisines, avec son URL telle quelle, ce qui montre à
 * l'utilisateur ce qui lui manque.
 *
 * Le chemin, la requête et le fragment sont écartés — l'agent en fait autant du
 * côté du coffre.
 *
 * @returns {string|null} origine canonique, ou `null` si l'URL est inexploitable.
 */
export function origineDUrlStockee(urlBrute) {
  if (typeof urlBrute !== "string") return null;
  const nettoyee = urlBrute.trim();
  if (nettoyee.length === 0) return null;
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(nettoyee)) return null;

  let url;
  try {
    url = new URL(nettoyee);
  } catch {
    return null;
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") return null;
  if (url.hostname.length === 0) return null;

  // Hôte écrit en Unicode : l'API URL le convertit en punycode, l'agent le
  // **refuse** (il n'accepte que de l'ASCII des deux côtés, pour que la
  // comparaison n'opère jamais que sur du punycode déjà écrit). Détecter la
  // conversion plutôt que réanalyser l'URL à la main : si un label commence par
  // `xn--` alors que le texte d'origine ne contient pas cette séquence, c'est
  // l'API qui l'a produite.
  const converti =
    url.hostname.split(".").some((label) => label.startsWith("xn--")) &&
    !nettoyee.toLowerCase().includes("xn--");
  if (converti) return null;

  return canoniser(url);
}

/**
 * Une URL stockée correspond-elle **exactement** à l'origine de la page ?
 *
 * Exactement veut dire : même schéma, même hôte, même port. Pas de
 * sous-chaîne, pas de joker, pas de sous-domaine, pas de rétrogradation de
 * schéma. `https://exemple.fr` et `https://exemple.fr:443` sont la même
 * origine, parce que l'API URL omet le port par défaut avant la comparaison —
 * pas parce que ce module en décide quoi que ce soit.
 *
 * **C'est la règle du document liant, et celle de l'agent.** docs/design.md §6.2
 * point 1 prescrit l'égalité exacte de l'hôte — il a été amendé dans ce sens, et
 * une rédaction antérieure de ce commentaire décrivait encore l'extension et
 * l'agent comme s'écartant tous deux d'un document qui aurait prescrit le
 * domaine enregistrable. `crates/sidvault-agent/src/origin.rs` compare lui aussi
 * l'hôte entier. Les trois disent la même chose, pour les raisons que le
 * document énonce : une Public Suffix List embarquée serait un fichier figé au
 * jour de la compilation dans un produit qui s'interdit tout appel réseau, et
 * accepter un sous-domaine non enregistré donnerait le mot de passe à quiconque
 * en obtient un. **Aucune Public Suffix List n'existe dans SidVault, d'aucun
 * côté.**
 *
 * S'y ajoute, du côté de l'extension, une raison qui n'existe pas côté agent :
 * elle n'a pas le droit d'envoyer un domaine dérivé, ni aucun verdict pré-calculé
 * (docs/design.md §7.1, et `FillArgs` n'a aucun champ où l'écrire). Ce canal
 * porte des faits que le navigateur rapporte, jamais une conclusion tirée par le
 * composant le moins fiable du système ; le calcul appartient au décideur, et le
 * lui livrer mâché serait exactement l'inversion que l'architecture existe pour
 * empêcher.
 *
 * Le coût de la règle stricte est visible et réparable — l'utilisateur ajoute
 * l'URL exacte à son entrée — et `classerEntrees` montre les entrées voisines
 * plutôt que de les taire, pour que ce coût ne se paye pas en disparition
 * silencieuse.
 */
export function correspondExactement(originePage, urlStockee) {
  if (typeof originePage !== "string" || originePage.length === 0) return false;
  return origineDUrlStockee(urlStockee) === originePage;
}

/**
 * Une URL stockée est-elle « voisine » de l'origine de la page ?
 *
 * Voisine veut dire : un hôte dont l'autre est un suffixe, à la frontière d'une
 * étiquette. `guichet.exemple.fr` est voisine de `exemple.fr`, et
 * `exemple.fr.malveillant.net` ne l'est pas — `malveillant.net` n'est pas un
 * suffixe d'étiquette de `exemple.fr`, et l'inverse non plus.
 *
 * **Cette relation n'autorise rien et ne sort jamais de l'extension.** Elle ne
 * sert qu'à décider si une entrée mérite d'être *mentionnée* sous « entrées
 * voisines, non proposées ». Ce n'est pas un domaine enregistrable — aucune
 * Public Suffix List n'est consultée nulle part dans SidVault, `exemple.co.uk` et
 * `autre.co.uk` ne sont donc pas voisines ici alors qu'un calcul eTLD+1 les
 * rapprocherait de `co.uk` — et rien de ce calcul n'est transmis à l'agent, ce
 * que docs/design.md §7.1 interdit.
 */
export function estVoisine(originePage, urlStockee) {
  if (typeof originePage !== "string" || originePage.length === 0) return false;
  const stockee = origineDUrlStockee(urlStockee);
  if (stockee === null || stockee === originePage) return false;

  let a;
  let b;
  try {
    a = new URL(originePage).hostname;
    b = new URL(stockee).hostname;
  } catch {
    return false;
  }
  if (a === b) return true;
  return a.endsWith(`.${b}`) || b.endsWith(`.${a}`);
}

/**
 * Range les entrées renvoyées par l'agent en deux paniers.
 *
 * **Le tri a lieu ici, et ne dépend d'aucun filtrage côté agent.** `ListArgs`
 * n'a aucun champ d'origine (`crates/sidvault-proto/src/message.rs`) : l'agent
 * renvoie donc les métadonnées de tout le coffre, ou ce que `folder`, `tag` et
 * `search` en ont laissé. Une version antérieure de ce module supposait un
 * filtrage côté agent et rangeait tout le reste dans `voisines`, ce qui aurait
 * affiché le coffre entier sous « entrées voisines » dès la première
 * intégration.
 *
 * `exactes` est ce que l'agent acceptera de remplir. `voisines` est un
 * sous-ensemble strict du reste — celui qui a un rapport visible avec l'hôte de
 * la page — et tout le reste est simplement ignoré.
 *
 * @param {string|null} originePage origine canonique de la page, ou `null`.
 * @param {Array<object>} entrees métadonnées d'entrées (jamais de secret).
 * @returns {{exactes: Array<object>, voisines: Array<object>}}
 */
export function classerEntrees(originePage, entrees) {
  const exactes = [];
  const voisines = [];
  if (!Array.isArray(entrees)) return { exactes, voisines };

  for (const entree of entrees) {
    const urls = Array.isArray(entree?.urls) ? entree.urls : [];
    if (urls.some((u) => correspondExactement(originePage, u))) {
      exactes.push(entree);
    } else if (urls.some((u) => estVoisine(originePage, u))) {
      voisines.push(entree);
    }
  }

  exactes.sort(comparerEntrees);
  voisines.sort(comparerEntrees);
  return { exactes, voisines };
}

/**
 * Ordre d'affichage : le nom d'utilisateur d'abord, le titre ensuite.
 *
 * Départager sur le nom d'utilisateur plutôt que sur la date de dernière
 * modification est délibéré : deux comptes sur le même site doivent apparaître
 * dans un ordre stable d'une ouverture à l'autre, sans quoi le clic devient une
 * loterie et le mauvais compte finit rempli.
 */
function comparerEntrees(a, b) {
  const ua = (a?.username ?? "").toLowerCase();
  const ub = (b?.username ?? "").toLowerCase();
  if (ua !== ub) return ua < ub ? -1 : 1;
  const ta = (a?.title ?? "").toLowerCase();
  const tb = (b?.title ?? "").toLowerCase();
  if (ta !== tb) return ta < tb ? -1 : 1;
  return String(a?.id ?? "").localeCompare(String(b?.id ?? ""));
}
