/*
 * Ce que le manifeste demande, et ce que l'extension charge.
 *
 * Ces tests ne vérifient pas un comportement mais une **promesse** : deux
 * permissions et pas une de plus, aucune ressource distante, aucune trace
 * d'outillage de boutique en ligne, et pas un `console` dans le code. Une
 * promesse de ce genre se casse par inadvertance en trois lignes ajoutées un
 * jour de hâte, et c'est exactement ce qu'un test est bon à empêcher.
 */

import { strict as assert } from "node:assert";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { describe, it } from "node:test";

const RACINE = fileURLToPath(new URL("..", import.meta.url));

/**
 * Lit le manifeste.
 *
 * Chrome et Edge acceptent les commentaires dans `manifest.json` — c'est ce qui
 * permet d'y justifier chaque permission à côté d'elle, comme ce jalon l'exige.
 * `JSON.parse` ne les accepte pas : les lignes entièrement commentées sont donc
 * retirées ici. Seules les lignes qui **commencent** par deux barres obliques le
 * sont, sans quoi les deux barres du motif d'hôte `https:` serait prises pour un
 * commentaire et le motif disparaîtrait du manifeste analysé.
 */
function lireManifeste() {
  const brut = readFileSync(path.join(RACINE, "manifest.json"), "utf8");
  const sansCommentaires = brut
    .split(/\r?\n/)
    .filter((ligne) => !/^\s*\/\//.test(ligne))
    .join("\n");
  return { brut, manifeste: JSON.parse(sansCommentaires) };
}

/** Tous les fichiers de l'extension, sauf les tests. */
function fichiers(extensions) {
  const trouves = [];
  const parcourir = (repertoire) => {
    for (const nom of readdirSync(repertoire)) {
      const complet = path.join(repertoire, nom);
      if (statSync(complet).isDirectory()) {
        if (nom === "tests" || nom === "node_modules") continue;
        parcourir(complet);
      } else if (extensions.some((e) => nom.endsWith(e))) {
        trouves.push(complet);
      }
    }
  };
  parcourir(RACINE);
  return trouves;
}

/**
 * Retire les commentaires d'un fichier JavaScript avant de le fouiller.
 *
 * Sans cela, ces tests échouent sur leurs propres explications : le commentaire
 * de `service.js` qui promet qu'aucun `console.log` ne reçoit d'objet venant du
 * relais contient, forcément, la chaîne `console.log`. Seuls les blocs et les
 * lignes **entièrement** commentées sont retirés, ce qui laisse intactes les
 * chaînes de caractères contenant deux barres obliques.
 */
function sansCommentaires(source) {
  return source
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .split(/\r?\n/)
    .filter((ligne) => !/^\s*\/\//.test(ligne))
    .join("\n");
}

describe("manifeste", () => {
  const { brut, manifeste } = lireManifeste();

  it("est un Manifest V3", () => {
    assert.equal(manifeste.manifest_version, 3);
  });

  it("ne demande que `nativeMessaging` et `activeTab`", () => {
    assert.deepEqual([...manifeste.permissions].sort(), ["activeTab", "nativeMessaging"]);
  });

  it("ne demande ni `tabs`, ni `scripting`, ni `storage`, ni `webNavigation`, ni le presse-papiers", () => {
    for (const permission of [
      "tabs",
      "scripting",
      "storage",
      "webNavigation",
      "webRequest",
      "clipboardWrite",
      "clipboardRead",
      "cookies",
      "downloads",
      "debugger",
      "management",
      "declarativeNetRequest",
    ]) {
      assert.equal(manifeste.permissions.includes(permission), false, permission);
    }
  });

  it("ne demande aucune permission d'hôte", () => {
    assert.equal(Object.hasOwn(manifeste, "host_permissions"), false);
    assert.equal(Object.hasOwn(manifeste, "optional_host_permissions"), false);
  });

  it("n'emploie `<all_urls>` dans aucune valeur", () => {
    // Le motif est nommé dans les commentaires du manifeste, pour dire qu'il est
    // écarté : c'est donc le manifeste **analysé** qu'il faut examiner, pas son
    // texte brut.
    assert.equal(JSON.stringify(manifeste).includes("<all_urls>"), false);
  });

  it("n'observe que https, et un seul motif", () => {
    assert.equal(manifeste.content_scripts.length, 1);
    assert.deepEqual(manifeste.content_scripts[0].matches, ["https://*/*"]);
    assert.equal(manifeste.content_scripts[0].all_frames, true);
  });

  // Ce test cherchait auparavant la justification dans un commentaire du
  // manifeste lui-même. Les commentaires en ont été retirés : `manifest.json`
  // doit être du JSON **strictement** valide. Chrome tolère peut-être les
  // commentaires, mais il ne le documente nulle part, et faire dépendre d'une
  // largesse d'analyseur non documentée le seul fichier qui décide si
  // l'extension se charge est un pari qu'un outil de sécurité n'a pas à
  // prendre. L'exigence, elle, ne change pas : aucune permission sans
  // justification écrite.
  it("justifie chaque permission dans docs/extension.md", () => {
    const doc = readFileSync(
      new URL("../../docs/extension.md", import.meta.url),
      "utf8",
    );
    for (const permission of manifeste.permissions) {
      assert.ok(
        doc.includes(permission),
        `${permission} n'est justifiée nulle part dans docs/extension.md`,
      );
    }
  });

  it("est du JSON strictement valide, sans commentaire ni virgule finale", () => {
    // `brut` est le texte du fichier, jamais le manifeste déjà analysé : c'est
    // bien la forme sur disque qui doit passer un analyseur strict, puisque
    // c'est elle que le navigateur lit.
    assert.doesNotThrow(
      () => JSON.parse(brut),
      "manifest.json doit être analysable sans prétraitement",
    );
  });

  it("porte la politique de sécurité la plus stricte, tout fermé par défaut", () => {
    const csp = manifeste.content_security_policy.extension_pages;
    assert.match(csp, /default-src 'none'/);
    assert.match(csp, /script-src 'self'/);
    assert.match(csp, /connect-src 'none'/);
    assert.match(csp, /object-src 'none'/);
    assert.match(csp, /base-uri 'none'/);
    assert.match(csp, /form-action 'none'/);
  });

  it("n'autorise ni script en ligne, ni évaluation, ni source distante", () => {
    const csp = manifeste.content_security_policy.extension_pages;
    for (const interdit of ["unsafe-inline", "unsafe-eval", "wasm-unsafe-eval", "http:", "https:", "data:", "*"]) {
      assert.equal(csp.includes(interdit), false, interdit);
    }
  });

  it("ne porte rien qui vise une boutique en ligne", () => {
    for (const clef of ["key", "update_url", "oauth2", "externally_connectable", "web_accessible_resources"]) {
      assert.equal(Object.hasOwn(manifeste, clef), false, clef);
    }
  });

  it("charge la donnée du logo avant le script qui la lit", () => {
    /*
     * `contenu.js` lit `globalThis.SidVaultMarque` au moment de poser l'icône.
     * Chargé après lui, le fichier de données existerait toujours mais
     * arriverait trop tard, et l'icône retomberait **silencieusement** sur le
     * cadenas de repli : une panne sans message, invisible en relecture, et que
     * seul l'ordre de cette liste décide. Même raison pour les deux autres.
     */
    const scripts = manifeste.content_scripts[0].js;
    for (const [avant, apres] of [
      ["src/contenu/modele-champs.js", "src/contenu/contenu.js"],
      ["src/contenu/generateur-mdp.js", "src/contenu/contenu.js"],
      ["src/contenu/marque-sidvault.js", "src/contenu/contenu.js"],
      ["src/contenu/theme-sidvault.js", "src/contenu/contenu.js"],
    ]) {
      const rangAvant = scripts.indexOf(avant);
      const rangApres = scripts.indexOf(apres);
      assert.notEqual(rangAvant, -1, avant);
      assert.notEqual(rangApres, -1, apres);
      assert.ok(rangAvant < rangApres, `${avant} doit être chargé avant ${apres}`);
    }
  });

  it("ne référence que des fichiers qui existent", () => {
    const cibles = [
      manifeste.background.service_worker,
      manifeste.action.default_popup,
      ...Object.values(manifeste.action.default_icon),
      ...Object.values(manifeste.icons),
      ...manifeste.content_scripts.flatMap((c) => c.js),
    ];
    for (const cible of cibles) {
      assert.doesNotThrow(() => statSync(path.join(RACINE, cible)), cible);
    }
  });
});

describe("aucune ressource distante", () => {
  it("aucune balise des pages de l'extension ne pointe vers l'extérieur", () => {
    for (const fichier of fichiers([".html"])) {
      const contenu = readFileSync(fichier, "utf8");
      const liens = [...contenu.matchAll(/\b(?:src|href)\s*=\s*"([^"]*)"/g)].map((m) => m[1]);
      for (const lien of liens) {
        assert.ok(
          !/^(?:[a-z]+:)?\/\//i.test(lien),
          `${path.relative(RACINE, fichier)} pointe vers ${lien}`,
        );
      }
    }
  });

  it("aucun script n'ouvre de connexion", () => {
    // La politique de sécurité de contenu l'interdit déjà pour les pages de
    // l'extension. Ce test couvre en plus le script de contenu, qui s'exécute
    // dans le monde isolé d'une page et n'est donc pas soumis à cette politique.
    const interdits = [
      /\bfetch\s*\(/,
      /\bXMLHttpRequest\b/,
      /\bWebSocket\b/,
      /\bEventSource\b/,
      /\bimportScripts\s*\(/,
      /\bnavigator\s*\.\s*sendBeacon\b/,
    ];
    for (const fichier of fichiers([".js"])) {
      const contenu = sansCommentaires(readFileSync(fichier, "utf8"));
      for (const motif of interdits) {
        assert.ok(!motif.test(contenu), `${path.relative(RACINE, fichier)} : ${motif}`);
      }
    }
  });

  it("aucune feuille de style n'importe ni ne charge de l'extérieur", () => {
    for (const fichier of fichiers([".css"])) {
      const contenu = readFileSync(fichier, "utf8");
      assert.ok(!/@import/.test(contenu), path.relative(RACINE, fichier));
      const urls = [...contenu.matchAll(/url\(([^)]*)\)/g)].map((m) => m[1].replace(/["']/g, ""));
      for (const u of urls) {
        assert.ok(!/^(?:[a-z]+:)?\/\//i.test(u), `${path.relative(RACINE, fichier)} : ${u}`);
      }
    }
  });

  it("aucune police n'est embarquée ni déclarée", () => {
    for (const fichier of fichiers([".css"])) {
      assert.ok(!/@font-face/.test(readFileSync(fichier, "utf8")), path.relative(RACINE, fichier));
    }
  });
});

describe("aucun secret dans une console", () => {
  it("le code de l'extension n'écrit jamais dans la console", () => {
    // La règle est « aucun secret dans un journal ». Elle est tenue par la
    // méthode la plus simple à vérifier : il n'y a aucun journal. Un `console.log`
    // ajouté un jour de débogage échouerait ici, ce qui est le but.
    for (const fichier of fichiers([".js"])) {
      const contenu = sansCommentaires(readFileSync(fichier, "utf8"));
      assert.ok(
        !/\bconsole\s*\.\s*(log|info|warn|error|debug|trace|dir|table)\b/.test(contenu),
        `${path.relative(RACINE, fichier)} écrit dans la console`,
      );
    }
  });

  it("rien n'est écrit sur le disque, par aucun moyen", () => {
    /*
     * **Le test qui garde la proposition d'enregistrement en mémoire.** Le service
     * worker retient brièvement un mot de passe **saisi**, en clair, le temps que
     * son propriétaire réponde à l'invite (`propositions.js`). Le poser dans
     * `chrome.storage.local` — la façon la plus naturelle de le faire survivre à
     * l'arrêt du service worker — l'écrirait en clair dans le profil de
     * l'extension, sur le disque, ce que ce projet refuse tout entier.
     *
     * Ce n'est donc pas seulement la permission `storage` qui n'est pas demandée
     * (ci-dessus) : aucun moyen de persister n'est nommé nulle part.
     */
    const interdits = [
      /\bchrome\s*\.\s*storage\b/,
      /\blocalStorage\b/,
      /\bsessionStorage\b/,
      /\bindexedDB\b/,
      /\bcaches\b/,
      /\bshowSaveFilePicker\b/,
    ];
    for (const fichier of fichiers([".js"])) {
      const contenu = sansCommentaires(readFileSync(fichier, "utf8"));
      for (const motif of interdits) {
        assert.ok(!motif.test(contenu), `${path.relative(RACINE, fichier)} : ${motif}`);
      }
    }
  });

  it("aucun mot du vocabulaire des secrets n'apparaît dans un texte d'échec", async () => {
    const { ECHECS, texteEchec } = await import("../src/commun/protocole.js");
    for (const code of Object.values(ECHECS)) {
      const texte = texteEchec(code);
      assert.equal(/mot de passe maître|fichier-clé|clé de récupération/i.test(texte), false, code);
    }
  });
});

describe("aucune dépendance", () => {
  it("le paquet ne déclare ni dépendance ni dépendance de développement", () => {
    const p = JSON.parse(readFileSync(path.join(RACINE, "package.json"), "utf8"));
    assert.deepEqual(p.dependencies, {});
    assert.deepEqual(p.devDependencies, {});
  });

  it("aucun `node_modules` n'a été installé dans l'extension", () => {
    assert.throws(() => statSync(path.join(RACINE, "node_modules")));
  });

  it("n'importe que des fichiers voisins : aucun paquet, donc aucun cadriciel", () => {
    // Plus fort qu'une liste de noms de cadriciels à interdire, et sans faux
    // positif — « vue » est un mot français, et le chercher dans des commentaires
    // rédigés en français ne prouve rien. Ce qui prouve quelque chose : tout ce
    // que l'extension importe est un chemin relatif. Un spécificateur nu,
    // `react`, `lodash` ou n'importe quel autre, échouerait ici.
    for (const fichier of fichiers([".js"])) {
      const contenu = sansCommentaires(readFileSync(fichier, "utf8"));
      const specificateurs = [
        ...contenu.matchAll(/\bfrom\s+["']([^"']+)["']/g),
        ...contenu.matchAll(/\bimport\s*\(\s*["']([^"']+)["']/g),
      ].map((m) => m[1]);
      for (const specificateur of specificateurs) {
        assert.ok(
          specificateur.startsWith("./") || specificateur.startsWith("../"),
          `${path.relative(RACINE, fichier)} importe ${specificateur}`,
        );
      }
    }
    // Et aucune page n'attache de script qui ne soit pas un fichier voisin.
    for (const fichier of fichiers([".html"])) {
      const contenu = readFileSync(fichier, "utf8");
      for (const m of contenu.matchAll(/<script[^>]*\ssrc\s*=\s*"([^"]+)"/g)) {
        assert.ok(!m[1].includes("//"), `${path.relative(RACINE, fichier)} : ${m[1]}`);
      }
    }
  });
});
