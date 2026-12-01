/*
 * Jetons de style et feuille des surfaces injectées dans la page.
 *
 * Script **classique**, chargé avant `contenu.js` dans le même monde isolé,
 * comme `modele-champs.js` et `marque-sidvault.js`.
 *
 * # Pourquoi ce fichier existe
 *
 * Les mêmes valeurs de couleur vivaient à trois endroits : `app.css` pour la
 * fenêtre de bureau, `popup.css` pour la fenêtre de l'extension, et un objet
 * littéral au milieu de `contenu.js` pour les surfaces injectées. Trois copies
 * recopiées à la main, que rien ne tenait ensemble. `tests/jetons.test.js`
 * les tient désormais d'accord, et ce fichier est la copie que lisent les
 * surfaces injectées.
 *
 * # La règle de partage, et c'est une règle de sécurité
 *
 * Rien de ce qui protège l'utilisateur ne passe par la feuille. Le partage est
 * strict :
 *
 *  - **`element.style` (CSSOM par élément) porte tout ce qui tient la
 *    garantie** : `all: initial`, `position`, `z-index`, dimensions,
 *    positionnement, et un socle de couleurs suffisant pour que chaque surface
 *    reste lisible. C'est ce que fait déjà `contenu.js`, et ça ne change pas.
 *  - **La feuille construite ne porte que le vernis** : les états `:hover`,
 *    `:focus-visible` et `:active`, le filet entre lignes voisines, la barre
 *    de défilement, les animations d'apparition et `prefers-reduced-motion`.
 *
 * Conséquence voulue : si la feuille n'était pas adoptée — navigateur trop
 * ancien, quota mémoire, comportement futur inconnu — les surfaces resteraient
 * positionnées, encapsulées et lisibles. Elles perdraient leur finition, pas
 * leur encapsulation. Aucune garantie ne repose sur un mécanisme neuf.
 *
 * # Pourquoi une feuille construite, et pas une balise `<style>`
 *
 * Mesuré, pas supposé, dans un cadre portant `default-src 'none'` (donc
 * `style-src` à `'none'`) :
 *
 *   | `element.style`                   | appliqué  |
 *   | `new CSSStyleSheet` + adoption    | appliqué  |
 *   | balise `<style>` dans la racine   | **bloquée** |
 *   | attribut `style="…"`              | **bloqué**  |
 *
 * Une feuille construite est du CSSOM, au même titre que `element.style` : la
 * politique de sécurité de contenu de la page ne la voit pas, là où elle tue
 * une balise `<style>` et un attribut `style`. C'est ce qui permet d'avoir de
 * vrais sélecteurs — `:hover`, `:focus-visible`, `@media` — sans rien céder de
 * ce que le commentaire d'origine de `contenu.js` protégeait.
 *
 * Le gain n'est pas que cosmétique : le survol était simulé à la main par des
 * écouteurs `mouseenter`/`mouseleave`, qui posaient un fond **en ligne** —
 * donc plus fort que toute feuille — et ne répondaient qu'à la souris. Rien au
 * clavier, et aucun `:focus-visible` possible.
 *
 * **Ce que cette feuille ne prétend pas faire.** Elle ne rend pas les surfaces
 * sensibles à un basculement de thème en cours d'affichage : le socle, lui,
 * fige le thème à la construction, et les faire diverger serait pire que de
 * n'en suivre aucun. Les couleurs d'état sont donc neutres au thème — voir la
 * note sur `--sv-survol` plus bas.
 *
 * # Ce que la feuille ne contient jamais
 *
 * Aucun `url(`. Une feuille de style est un moyen de faire émettre une requête
 * réseau à la page (`background-image`, `@font-face`, `@import`), et cette
 * extension ne parle à personne. `tests/jetons.test.js` le vérifie sur le
 * texte de la feuille, ce qu'aucun test ne pouvait faire tant que le style
 * était éparpillé en objets littéraux.
 */

(function () {
  "use strict";

  /*
   * Les jetons, sous leurs noms canoniques — ceux de `app.css` et de
   * `popup.css`. Le test de cohérence compare ces trois tables nom par nom :
   * en ajouter un ici sans l'ajouter là-bas fait échouer la suite.
   */
  const CLAIR = {
    fond: "#f2f5f5",
    "fond-volet": "#ffffff",
    "fond-creux": "#e7eded",
    trait: "#d3dddd",
    "trait-fort": "#b6c4c4",
    texte: "#122022",
    "texte-doux": "#4b5f62",
    "texte-faible": "#7a8c8f",
    accent: "#0d7a5f",
    "accent-fond": "#d9f2e8",
    danger: "#a32c22",
    "danger-fond": "#f8e4e2",
    succes: "#2c6b47",
  };

  const SOMBRE = {
    fond: "#0f1617",
    "fond-volet": "#162022",
    "fond-creux": "#1d292b",
    trait: "#283638",
    "trait-fort": "#384a4d",
    texte: "#e4eeee",
    "texte-doux": "#9fb2b4",
    "texte-faible": "#72878a",
    accent: "#4fd1a6",
    "accent-fond": "#10372d",
    danger: "#e8837a",
    "danger-fond": "#3a2220",
    succes: "#7fc39b",
  };

  /**
   * Le thème courant du système.
   *
   * Utilisé pour le **socle** posé par `element.style`, celui qui doit tenir
   * même sans feuille. La feuille, elle, n'appelle pas cette fonction : son
   * `@media` est réévalué par le moteur, donc elle suit un basculement en
   * cours de route là où ce relevé-ci fige l'instant de la construction.
   */
  function sombreActif() {
    return globalThis.matchMedia?.("(prefers-color-scheme: dark)")?.matches === true;
  }

  function jetons() {
    return sombreActif() ? SOMBRE : CLAIR;
  }

  /**
   * Les sept couleurs du socle, sous les noms courts qu'emploie `contenu.js`.
   *
   * C'est une **vue** sur les jetons canoniques, pas une quatrième copie : si
   * une valeur change ci-dessus, elle change ici sans intervention.
   */
  function palette() {
    const j = jetons();
    return {
      fond: j["fond-volet"],
      trait: j["trait-fort"],
      texte: j.texte,
      doux: j["texte-doux"],
      accent: j.accent,
      accentTexte: j["fond-volet"],
      creux: j["fond-creux"],
    };
  }

  /**
   * Couleurs des avatars de compte, choisies pour s'accorder à l'accent
   * émeraude et porter un texte blanc lisible, en clair comme en sombre.
   * Une gamme fermée plutôt qu'une teinte calculée : une teinte libre tombait
   * parfois sur un violet ou un jaune criards.
   */
  const AVATARS = Object.freeze([
    "#0d7a5f",
    "#2f6f8f",
    "#4f5fb0",
    "#7a52a3",
    "#a24f6a",
    "#a85a2e",
    "#6b7a2a",
    "#2d7f86",
  ]);

  /** La couleur d'avatar d'un compte : stable pour un même titre. */
  function couleurAvatar(texte) {
    let h = 0;
    for (const c of String(texte ?? "")) h = (h * 31 + c.codePointAt(0)) % 997;
    return AVATARS[h % AVATARS.length];
  }

  /** Les jetons d'une table, en déclarations CSS de propriétés personnalisées. */
  function declarations(table) {
    return Object.entries(table)
      .map(([nom, valeur]) => `    --sv-${nom}: ${valeur};`)
      .join("\n");
  }

  /*
   * La pile de polices : rien qui se télécharge, uniquement ce que Windows
   * fournit déjà. Même règle que `popup.css` et `app.css`.
   */
  const POLICE = '"Segoe UI Variable Text", "Segoe UI", system-ui, sans-serif';
  const POLICE_MONO = 'ui-monospace, "Cascadia Code", "Segoe UI Mono", Consolas, monospace';

  /*
   * # La règle qui gouverne tout ce qui suit
   *
   * **Cette feuille ne déclare jamais une propriété que le socle pose déjà.**
   *
   * Ce n'est pas une préférence de style, c'est une contrainte de la cascade :
   * une déclaration en ligne l'emporte sur n'importe quelle règle de feuille.
   * Redéclarer ici un fond, une police ou une marge que `contenu.js` pose par
   * `styler()` produirait une règle morte — sans erreur, sans avertissement,
   * et invisible à la relecture.
   *
   * Le partage est donc net : le socle porte **tout le statique** (fonds,
   * couleurs, bordures, rayons, ombres, espacements, polices), la feuille
   * porte **ce que le statique ne sait pas exprimer** — les états `:hover`,
   * `:focus-visible` et `:active`, les transitions, les séparateurs en
   * `::before`, la barre de défilement, et le respect de
   * `prefers-reduced-motion`.
   *
   * Corollaire pratique, vérifié par `tests/jetons.test.js` : les propriétés
   * personnalisées ci-dessous ne servent qu'aux règles d'état. Le socle, lui,
   * lit les mêmes valeurs par `palette()`.
   */
  const CSS = `
:host {
${declarations(CLAIR)}
    --sv-anneau: 0 0 0 2px var(--sv-accent);

    /*
     * # Les trois teintes d'état, volontairement neutres au thème
     *
     * Elles ne figurent dans aucun bloc @media, et c'est le point : le socle en
     * ligne fige le thème à la construction de la surface, la feuille le
     * réévalue en continu. Une couleur d'état tirée de la table claire ou
     * sombre les ferait donc diverger dès qu'un basculement système survient
     * pendant qu'un panneau est ouvert — fond clair, survol sombre, texte
     * illisible.
     *
     * Un gris translucide se pose correctement sur les deux fonds sans avoir
     * à savoir lequel est là. Le désaccord devient impossible plutôt que rare,
     * ce qui vaut mieux qu'un défaut qu'on ne reproduit qu'une fois sur cent.
     */
    --sv-survol: rgba(128, 128, 128, .16);
    --sv-appui: rgba(128, 128, 128, .28);
    --sv-filet: rgba(128, 128, 128, .22);
}

@media (prefers-color-scheme: dark) {
  :host {
${declarations(SOMBRE)}
  }
}

/* ---------- Le panneau de remplissage rapide ---------- */

.sv-panneau {
  overscroll-behavior: contain;
  scrollbar-width: thin;
  scrollbar-color: var(--sv-trait-fort) transparent;
  animation: sv-entree 130ms ease-out;
}

/* ---------- Une entrée du panneau ---------- */

/*
 * # Pourquoi des \`!important\` ici, et seulement ici
 *
 * Les lignes, les boutons du panneau et l'icône portent \`all: initial\` **en
 * ligne** — ce qui neutralise l'habillage que le navigateur donne d'office à
 * un \`button\`. Une déclaration en ligne l'emporte sur toute règle de
 * feuille : sans \`!important\`, chacune des règles d'état ci-dessous serait
 * muette, et l'aurait été **sans rien signaler**.
 *
 * Mesuré plutôt que supposé, sur ce même code avant correction : au survol,
 * le liseré montait bien à 40,5 px — un pseudo-élément échappe au style en
 * ligne de son élément — mais le fond restait transparent, l'ombre \`none\`
 * et \`transition-property\` valait \`all\`, c'est-à-dire la valeur initiale.
 *
 * La portée reste étroite, et c'est ce qui rend la chose tenable : uniquement
 * les états (\`:hover\`, \`:focus-visible\`, \`:active\`) et le filet entre
 * lignes voisines, uniquement sur les trois sélecteurs concernés. Tout ce qui
 * est statique — couleurs, polices, espacements, transitions — reste dans le
 * socle, sans \`!important\`, parce que rien ne le conteste.
 */

/*
 * Le liseré d'accent au survol, en ::before plutôt qu'en border-left : la
 * largeur de la ligne ne bouge alors pas d'un pixel entre le repos et le
 * survol. Un décalage à chaque passage de souris se voit plus qu'il n'aide.
 */
.sv-ligne::before {
  content: "";
  position: absolute;
  left: 3px;
  top: 50%;
  width: 2px;
  height: 0;
  border-radius: 2px;
  background: var(--sv-accent);
  transform: translateY(-50%);
  transition: height 130ms ease;
}

.sv-ligne:hover,
.sv-ligne:focus-visible {
  background: var(--sv-survol) !important;
}

.sv-ligne:hover::before,
.sv-ligne:focus-visible::before {
  height: calc(100% - 14px);
}

.sv-ligne:focus-visible {
  outline: none !important;
  box-shadow: var(--sv-anneau) !important;
}

.sv-ligne:active {
  background: var(--sv-appui) !important;
}

/*
 * Un filet entre deux lignes voisines, jamais au-dessus de la première. Il
 * s'efface sous le curseur : le fond du survol suffit alors à séparer, et
 * garder les deux ferait du bruit.
 */
.sv-ligne + .sv-ligne {
  box-shadow: inset 0 1px 0 var(--sv-filet) !important;
}

.sv-ligne:hover,
.sv-ligne:hover + .sv-ligne {
  box-shadow: none !important;
}

/*
 * Un titre trop long se coupe au lieu de replier la ligne sur deux hauteurs :
 * une liste dont les lignes n'ont pas la même hauteur se parcourt mal.
 */
.sv-ligne-titre,
.sv-ligne-sous {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.sv-ligne-sous {
  margin-top: 1px;
}

/* ---------- Boutons du panneau ---------- */

.sv-bouton:focus-visible {
  outline: none !important;
  box-shadow: var(--sv-anneau) !important;
}

.sv-bouton--principal:hover {
  filter: brightness(1.08) !important;
}

.sv-bouton--principal:active {
  filter: brightness(.94) !important;
}

/* ---------- L'icône dans le champ ---------- */

.sv-icone:hover {
  transform: scale(1.08) !important;
}

.sv-icone:active {
  transform: scale(.96) !important;
}

.sv-icone:focus-visible {
  outline: none !important;
  box-shadow: var(--sv-anneau) !important;
}

/* ---------- Les deux invites ---------- */

.sv-invite {
  animation: sv-entree 150ms ease-out;
}

.sv-invite-titre {
  letter-spacing: -.01em;
}

.sv-b {
  transition: background-color 110ms ease, filter 110ms ease;
}

.sv-b:focus-visible {
  outline: none;
  box-shadow: var(--sv-anneau);
}

.sv-b--principal:hover {
  filter: brightness(1.08);
}

.sv-b--principal:active {
  filter: brightness(.94);
}

/*
 * Seul le fond change au survol d'un bouton discret. Sa bordure et sa couleur
 * de texte sont posées en ligne par le socle, donc hors d'atteinte d'ici — et
 * les redéclarer ne ferait qu'ajouter deux règles mortes.
 */
.sv-b--discret:hover {
  background: var(--sv-survol);
}

@keyframes sv-entree {
  from {
    opacity: 0;
    transform: translateY(-4px);
  }
}

/*
 * Une apparition animée sur un panneau qu'on ouvre plusieurs fois par jour
 * devient une gêne pour qui a demandé moins de mouvement. Même clause que
 * popup.css et app.css.
 */
@media (prefers-reduced-motion: reduce) {
  .sv-panneau,
  .sv-invite,
  .sv-ligne,
  .sv-ligne::before,
  .sv-bouton,
  .sv-icone,
  .sv-b {
    animation-duration: 0ms !important;
    transition-duration: 0ms !important;
  }
}
`;

  /**
   * Adopte la feuille dans une racine fantôme.
   *
   * Rend `true` si elle a pris, `false` sinon. Un `false` n'est pas une panne à
   * rattraper : le socle posé par `element.style` a déjà tout ce qu'il faut
   * pour que la surface soit lisible et encapsulée. L'appelant n'a donc aucun
   * chemin de repli à exercer — c'est délibéré, un repli qu'on n'emprunte
   * jamais est un repli qui pourrit.
   *
   * Aucune feuille n'est mise en cache entre deux surfaces : elles sont
   * construites à la demande, et une surface fermée emporte la sienne. Le coût
   * est négligeable devant le risque de partager un objet mutable entre des
   * racines dont l'une pourrait être atteinte.
   */
  function adopter(racine) {
    try {
      const feuille = new globalThis.CSSStyleSheet();
      feuille.replaceSync(CSS);
      racine.adoptedStyleSheets = [feuille];
      return true;
    } catch {
      return false;
    }
  }

  globalThis.SidVaultTheme = {
    CLAIR,
    SOMBRE,
    POLICE,
    POLICE_MONO,
    jetons,
    palette,
    AVATARS,
    couleurAvatar,
    CSS,
    adopter,
  };
})();
