/*
 * Les jetons de style, tenus d'accord entre les trois surfaces du produit.
 *
 * # Le défaut que ce fichier ferme
 *
 * Les mêmes couleurs vivaient à trois endroits, recopiées à la main :
 * `crates/sidvault-ui/ui/app.css` pour la fenêtre de bureau,
 * `extension/src/fenetre/popup.css` pour la fenêtre de l'extension, et un objet
 * littéral au milieu de `contenu.js` pour les surfaces injectées dans la page.
 * `popup.css` dit lui-même l'intention — « deux apparences pour un même
 * gestionnaire de mots de passe seraient un défaut, pas une variation » — mais
 * rien ne la tenait. Changer un accent dans un fichier et l'oublier dans les
 * deux autres passait la relecture, la CI, et ne se voyait qu'à l'usage, en
 * ouvrant deux fenêtres côte à côte.
 *
 * C'est le même procédé que `packaging/` : plutôt qu'un générateur et une étape
 * de construction — que l'extension n'a délibérément pas —, un test qui échoue
 * dès que deux fichiers écrits à la main cessent de dire la même chose.
 *
 * # Le sens de la comparaison
 *
 * `theme-sidvault.js` déclare le **sous-ensemble** dont les surfaces injectées
 * ont besoin ; les deux feuilles peuvent en déclarer davantage. Le test exige
 * donc que chaque jeton du thème existe, à la même valeur, dans les deux
 * feuilles — et que les deux feuilles s'accordent entre elles sur tout ce
 * qu'elles ont en commun.
 */

import { strict as assert } from "node:assert";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import vm from "node:vm";

const RACINE_EXTENSION = new URL("..", import.meta.url);
const RACINE_DEPOT = new URL("../../", import.meta.url);

const APP_CSS = readFileSync(new URL("crates/sidvault-ui/ui/app.css", RACINE_DEPOT), "utf8");
const POPUP_CSS = readFileSync(new URL("src/fenetre/popup.css", RACINE_EXTENSION), "utf8");

/**
 * Charge `theme-sidvault.js` comme le navigateur le ferait : script classique,
 * dans un contexte neuf, qui publie sur `globalThis`. Même principe que
 * `chargerModeleChamps` dans `aide.js`.
 */
function chargerTheme() {
  const source = readFileSync(new URL("src/contenu/theme-sidvault.js", RACINE_EXTENSION), "utf8");
  const contexte = vm.createContext({});
  vm.runInContext(source, contexte, { filename: "theme-sidvault.js" });
  const theme = contexte.SidVaultTheme;
  if (!theme) throw new Error("theme-sidvault.js n'a rien publié");
  return theme;
}

/**
 * Les propriétés personnalisées d'un bloc `:root`.
 *
 * `sombre: true` vise celui qui est imbriqué dans
 * `@media (prefers-color-scheme: dark)`, `false` celui de premier niveau. Les
 * deux feuilles ont exactement cette forme, et un changement de structure fera
 * échouer le test plutôt que de le rendre silencieusement vide — d'où
 * l'assertion sur le nombre de jetons trouvés.
 */
function jetonsDe(css, sombre) {
  const bloc = sombre
    ? /@media\s*\(prefers-color-scheme:\s*dark\)\s*\{\s*:root\s*\{([^}]*)\}/.exec(css)
    : /:root\s*\{([^}]*)\}/.exec(css);
  assert.ok(bloc, `bloc :root ${sombre ? "sombre" : "clair"} introuvable`);

  const table = {};
  for (const [, nom, valeur] of bloc[1].matchAll(/--([\w-]+)\s*:\s*([^;]+);/g)) {
    table[nom] = valeur.trim();
  }
  assert.ok(Object.keys(table).length > 5, "bloc :root anormalement vide");
  return table;
}

const THEME = chargerTheme();

const FEUILLES = [
  ["app.css (fenêtre de bureau)", APP_CSS],
  ["popup.css (fenêtre de l'extension)", POPUP_CSS],
];

describe("les jetons de style ne divergent pas entre les trois surfaces", () => {
  for (const [nomFeuille, css] of FEUILLES) {
    for (const [libelle, sombre, table] of [
      ["clair", false, THEME.CLAIR],
      ["sombre", true, THEME.SOMBRE],
    ]) {
      it(`${nomFeuille} porte les mêmes jetons ${libelle} que theme-sidvault.js`, () => {
        const declares = jetonsDe(css, sombre);
        for (const [nom, valeur] of Object.entries(table)) {
          assert.equal(
            declares[nom],
            valeur,
            `--${nom} (${libelle}) : ${nomFeuille} dit ${declares[nom]}, theme-sidvault.js dit ${valeur}`,
          );
        }
      });
    }
  }

  for (const [libelle, sombre] of [
    ["clair", false],
    ["sombre", true],
  ]) {
    it(`app.css et popup.css s'accordent sur leurs jetons ${libelle} communs`, () => {
      const app = jetonsDe(APP_CSS, sombre);
      const popup = jetonsDe(POPUP_CSS, sombre);
      const communs = Object.keys(app).filter((nom) => nom in popup);
      assert.ok(communs.length > 5, "les deux feuilles n'ont presque aucun jeton en commun");
      for (const nom of communs) {
        assert.equal(popup[nom], app[nom], `--${nom} (${libelle}) diverge entre les deux fenêtres`);
      }
    });
  }

  it("app.css porte la même gamme d'avatars que l'extension, dans le même ordre", () => {
    // L'ordre compte autant que les couleurs : le rang d'un compte est le même
    // calcul des deux côtés (`couleurAvatar`, `rangAvatar` d'icones.js), donc
    // une permutation donnerait à un même compte deux couleurs différentes.
    const classes = [...APP_CSS.matchAll(/\.avatar-(\d+)\s*\{\s*background:\s*(#[0-9a-f]{6});/gi)];
    assert.ok(classes.length > 0, "aucune classe .avatar-N dans app.css");
    const parRang = classes.sort((a, b) => Number(a[1]) - Number(b[1])).map((m) => m[2].toLowerCase());
    assert.deepEqual(parRang, [...THEME.AVATARS]);
  });
});

/*
 * Ces deux-là ne surveillent pas la cohérence mais la posture réseau, et ils
 * n'étaient pas écrivables tant que le style des surfaces injectées était
 * éparpillé en objets littéraux : il n'y avait aucun texte à inspecter.
 */
describe("la feuille injectée dans les pages ne parle à personne", () => {
  it("ne contient aucune ressource à charger", () => {
    for (const motif of ["url(", "@import", "//"]) {
      assert.ok(
        !THEME.CSS.includes(motif),
        `la feuille contient ${motif} — une feuille de style est un moyen de faire émettre une requête réseau`,
      );
    }
  });

  it("ne fixe aucune couleur d'état dans un bloc @media", () => {
    /*
     * Le socle en ligne fige le thème à la construction de la surface ; la
     * feuille, elle, réévalue ses `@media` en continu. Une couleur d'état
     * placée dans un `@media` divergerait donc du socle dès qu'un basculement
     * système survient pendant qu'un panneau est ouvert : fond clair, survol
     * sombre, texte illisible.
     *
     * Les trois teintes d'état sont donc définies une seule fois, hors de tout
     * `@media`. Ce test échoue si quelqu'un les y déplace « pour bien faire ».
     */
    // Les commentaires d'abord : l'un d'eux **parle** de `@media`, et
    // découper dessus rangerait les déclarations voisines du mauvais côté.
    const sansCommentaires = THEME.CSS.replace(/\/\*[\s\S]*?\*\//g, "");
    for (const bloc of sansCommentaires.split("@media").slice(1)) {
      for (const teinte of ["--sv-survol", "--sv-appui", "--sv-filet"]) {
        assert.ok(
          !bloc.includes(`${teinte}:`),
          `${teinte} est redéfini sous un @media — il doit rester neutre au thème`,
        );
      }
    }
  });

  it("n'énumère que des polices déjà présentes sur le poste", () => {
    // `@font-face` est l'autre porte : elle ne se voit pas dans un `url(` si la
    // source est une `data:` URI, et embarquer une police dans l'extension
    // reviendrait à en alourdir chaque page pour un gain d'apparence.
    assert.ok(!THEME.CSS.includes("@font-face"), "aucune police ne doit être déclarée");
    for (const pile of [THEME.POLICE, THEME.POLICE_MONO]) {
      assert.ok(!pile.includes("url("), "la pile de polices ne doit rien charger");
    }
  });
});

/*
 * Le piège que ce bloc ferme, et il a réellement mordu pendant l'écriture de
 * cette feuille.
 *
 * Les lignes du panneau, ses boutons et l'icône portent `all: initial` **en
 * ligne**, pour neutraliser l'habillage que le navigateur donne d'office à un
 * `button`. Une déclaration en ligne l'emporte sur n'importe quelle règle de
 * feuille : toute règle d'état visant ces trois classes est donc muette si
 * elle n'est pas marquée `!important` — muette **sans rien signaler**, ni
 * erreur, ni avertissement, et invisible en relecture.
 *
 * Mesuré sur la première version : au survol, le liseré montait bien (un
 * pseudo-élément échappe au style en ligne de son élément) mais le fond
 * restait transparent et l'ombre valait `none`. La moitié du travail ne se
 * voyait pas.
 */
describe("les règles d'état l'emportent sur le socle posé en ligne", () => {
  /** Les trois classes dont les éléments portent `all: initial` en ligne. */
  const SOUS_SOCLE = ["sv-ligne", "sv-bouton", "sv-icone"];
  const ETATS = [":hover", ":focus-visible", ":active"];

  /** Les règles de la feuille, en paires sélecteur / déclarations. */
  function reglesDe(css) {
    // Les commentaires porteraient de fausses accolades.
    const sansCommentaires = css.replace(/\/\*[\s\S]*?\*\//g, "");
    // Les blocs `@media` sont écartés : leurs propres règles sont examinées
    // par le test du mouvement réduit, et elles y sont déjà `!important`.
    const sansMedia = sansCommentaires.replace(/@media[^{]*\{(?:[^{}]*\{[^}]*\})*[^}]*\}/g, "");
    return [...sansMedia.matchAll(/([^{}]+)\{([^}]*)\}/g)].map(([, selecteur, corps]) => ({
      selecteur: selecteur.trim(),
      declarations: corps
        .split(";")
        .map((d) => d.trim())
        .filter(Boolean),
    }));
  }

  const REGLES = reglesDe(THEME.CSS);

  it("la feuille se laisse bien découper en règles", () => {
    assert.ok(REGLES.length > 10, `seulement ${REGLES.length} règles trouvées`);
  });

  it("chaque règle d'état sur un élément à `all: initial` est marquée !important", () => {
    let vues = 0;
    for (const { selecteur, declarations } of REGLES) {
      // Un pseudo-élément n'hérite pas du style en ligne de son élément : ses
      // règles n'ont donc pas besoin de forcer, et ne doivent pas le faire.
      if (selecteur.includes("::")) continue;
      const viseUnSousSocle = SOUS_SOCLE.some((classe) => selecteur.includes(`.${classe}`));
      const estUnEtat =
        ETATS.some((etat) => selecteur.includes(etat)) || selecteur.includes("+");
      if (!viseUnSousSocle || !estUnEtat) continue;

      vues += 1;
      for (const declaration of declarations) {
        assert.ok(
          declaration.endsWith("!important"),
          `« ${selecteur} » : « ${declaration} » sera ignorée, le socle la pose en ligne`,
        );
      }
    }
    // Un test qui ne trouve rien à vérifier passerait sans rien protéger.
    assert.ok(vues >= 6, `seulement ${vues} règles d'état examinées`);
  });
});
