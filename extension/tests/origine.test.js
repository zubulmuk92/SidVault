/*
 * Calcul d'origine et correspondance.
 *
 * C'est la table de décision anti-hameçonnage vue depuis l'extension. Elle ne
 * remplace pas celle de l'agent — docs/design.md §9 en fait « la suite de tests
 * la plus précieuse du projet », et elle vit du côté qui décide. Celle-ci fixe
 * ce que l'extension propose, pour qu'elle ne propose jamais ce que l'agent
 * refusera, ni l'inverse.
 */

import { strict as assert } from "node:assert";
import { describe, it } from "node:test";

import {
  MOTIFS,
  classerEntrees,
  correspondExactement,
  estVoisine,
  origineDeLOnglet,
  origineDUrlStockee,
  texteMotif,
} from "../src/commun/origine.js";

describe("origine d'un onglet", () => {
  it("accepte une page https et n'en garde que le schéma, l'hôte et le port", () => {
    const r = origineDeLOnglet("https://exemple.fr/connexion?retour=%2Fcompte#bas");
    assert.equal(r.origine, "https://exemple.fr");
    assert.equal(r.remplissable, true);
    assert.equal(r.motif, MOTIFS.ok);
  });

  it("conserve un port explicite non standard", () => {
    assert.equal(origineDeLOnglet("https://exemple.fr:8443/x").origine, "https://exemple.fr:8443");
  });

  it("traite le port 443 explicite comme l'origine sans port", () => {
    assert.equal(origineDeLOnglet("https://exemple.fr:443/x").origine, "https://exemple.fr");
  });

  it("refuse http, tout en nommant l'origine pour l'afficher", () => {
    const r = origineDeLOnglet("http://exemple.fr/connexion");
    assert.equal(r.remplissable, false);
    assert.equal(r.motif, MOTIFS.httpRefuse);
    assert.equal(r.origine, "http://exemple.fr");
  });

  it("refuse les pages internes du navigateur en les nommant comme telles", () => {
    for (const url of [
      "chrome://extensions",
      "edge://settings",
      "chrome-extension://abcdefghijklmnop/popup.html",
      "devtools://devtools/bundled/x.html",
      "about:blank",
    ]) {
      const r = origineDeLOnglet(url);
      assert.equal(r.remplissable, false, url);
      assert.equal(r.motif, MOTIFS.schemeInterne, url);
    }
  });

  it("refuse ce qui n'est pas une page web", () => {
    for (const url of [
      "file:///C:/tmp/connexion.html",
      "data:text/html,<input type=password>",
      "ftp://exemple.fr/",
      "view-source:https://exemple.fr/",
      "blob:https://exemple.fr/6f1a",
    ]) {
      const r = origineDeLOnglet(url);
      assert.equal(r.remplissable, false, url);
      assert.equal(r.motif, MOTIFS.schemeNonWeb, url);
    }
  });

  it("distingue une adresse que le navigateur n'a pas donnée d'une adresse illisible", () => {
    // Le premier cas est celui d'un onglet sur lequel `activeTab` n'a pas été
    // accordée : le navigateur laisse `url` vide. Le second est une valeur
    // présente mais inexploitable. Les confondre a produit un message trompeur.
    assert.equal(origineDeLOnglet(undefined).motif, MOTIFS.adresseIndisponible);
    assert.equal(origineDeLOnglet("").motif, MOTIFS.adresseIndisponible);
    assert.equal(origineDeLOnglet("pas une url").motif, MOTIFS.urlIllisible);
    assert.equal(origineDeLOnglet(42).motif, MOTIFS.urlIllisible);
  });

  it("écarte les identifiants portés par l'URL", () => {
    assert.equal(
      origineDeLOnglet("https://camille:motdepasse@exemple.fr/x").origine,
      "https://exemple.fr",
    );
  });

  it("ramène un homographe IDN à sa forme punycode", () => {
    // « pаypal.com » avec un а cyrillique. L'API URL le convertit, donc la
    // comparaison ne peut pas se faire sur l'apparence.
    const r = origineDeLOnglet("https://p\u0430ypal.com/connexion");
    assert.equal(r.origine, "https://xn--pypal-4ve.com");
    assert.notEqual(r.origine, "https://paypal.com");
  });

  it("replie la casse de l'hôte, jamais celle du chemin", () => {
    assert.equal(origineDeLOnglet("https://EXEMPLE.FR/Compte").origine, "https://exemple.fr");
  });

  it("donne un texte français pour chaque motif, connu ou non", () => {
    for (const motif of Object.values(MOTIFS)) {
      assert.ok(texteMotif(motif).length > 0, motif);
    }
    assert.ok(texteMotif("motif-que-personne-n-a-defini").length > 0);
  });
});

describe("origine d'une URL stockée", () => {
  it("exige un schéma explicite, comme le fait l'agent", () => {
    // `sidvault_agent::origin::parse_stored_url_origin` refuse « exemple.fr » :
    // compléter en https ici afficherait un bouton « Remplir » que l'agent
    // refuserait sans exception.
    assert.equal(origineDUrlStockee("exemple.fr"), null);
    assert.equal(origineDUrlStockee("www.exemple.fr/connexion"), null);
  });

  it("n'en retient que l'origine, chemin, requête et fragment écartés", () => {
    assert.equal(origineDUrlStockee("https://exemple.fr/connexion?x=1#a"), "https://exemple.fr");
    assert.equal(origineDUrlStockee("  https://exemple.fr/connexion  "), "https://exemple.fr");
  });

  it("conserve http quand il est écrit", () => {
    assert.equal(origineDUrlStockee("http://exemple.fr"), "http://exemple.fr");
  });

  it("retire un point final unique, comme le fait l'agent", () => {
    assert.equal(origineDUrlStockee("https://exemple.fr."), "https://exemple.fr");
    assert.equal(origineDUrlStockee("https://exemple.fr./connexion"), "https://exemple.fr");
  });

  it("refuse un hôte écrit en Unicode, que l'agent refuse aussi", () => {
    // L'agent n'accepte que de l'ASCII des deux côtés, pour que la comparaison
    // n'opère jamais que sur du punycode déjà écrit. Une entrée dont l'URL porte
    // un hôte Unicode ne se remplira donc jamais : mieux vaut ne pas la proposer.
    assert.equal(origineDUrlStockee("https://pаypal.com"), null);
    // Écrit en punycode, en revanche, c'est de l'ASCII et l'agent l'accepte.
    assert.equal(origineDUrlStockee("https://xn--pypal-4ve.com"), "https://xn--pypal-4ve.com");
  });

  it("rejette ce qui n'est pas une adresse web", () => {
    for (const url of [
      "",
      "   ",
      null,
      7,
      "otpauth://totp/x",
      "javascript:alert(1)",
      "https://",
      "//exemple.fr",
      "https:/exemple.fr",
    ]) {
      assert.equal(origineDUrlStockee(url), null, String(url));
    }
  });
});

describe("correspondance exacte", () => {
  const page = "https://exemple.fr";

  it("accepte l'origine identique, quel que soit le chemin stocké", () => {
    assert.ok(correspondExactement(page, "https://exemple.fr"));
    assert.ok(correspondExactement(page, "https://exemple.fr/connexion?x=1"));
    assert.ok(correspondExactement(page, "https://exemple.fr:443/"));
    assert.ok(correspondExactement(page, "https://EXEMPLE.FR/Connexion"));
    assert.ok(correspondExactement(page, "https://exemple.fr./connexion"));
  });

  it("refuse un sous-domaine, dans les deux sens", () => {
    assert.ok(!correspondExactement(page, "https://login.exemple.fr"));
    assert.ok(!correspondExactement("https://login.exemple.fr", "https://exemple.fr"));
  });

  it("refuse le suffixe trompeur", () => {
    // Le cas nommé par docs/design.md §6.2 point 1 : une comparaison par
    // sous-chaîne l'accepterait.
    assert.ok(!correspondExactement(page, "https://exemple.fr.malveillant.net"));
    assert.ok(!correspondExactement("https://exemple.fr.malveillant.net", "https://exemple.fr"));
    assert.ok(!correspondExactement(page, "https://exemple.frais"));
  });

  it("refuse une rétrogradation de schéma", () => {
    assert.ok(!correspondExactement(page, "http://exemple.fr"));
    assert.ok(!correspondExactement("http://exemple.fr", "https://exemple.fr"));
  });

  it("refuse un port différent", () => {
    assert.ok(!correspondExactement(page, "https://exemple.fr:8443"));
    assert.ok(!correspondExactement("https://exemple.fr:8443", "https://exemple.fr:8444"));
  });

  it("refuse l'homographe punycode", () => {
    assert.ok(!correspondExactement("https://xn--pypal-4ve.com", "https://paypal.com"));
  });

  it("refuse tout quand l'origine de la page est absente", () => {
    assert.ok(!correspondExactement(null, "https://exemple.fr"));
    assert.ok(!correspondExactement("", "https://exemple.fr"));
  });
});

describe("classement des entrées renvoyées par l'agent", () => {
  const entree = (id, username, urls, extra = {}) => ({
    id,
    title: `Entrée ${id}`,
    username,
    urls,
    has_totp: false,
    ...extra,
  });

  it("sépare les correspondances exactes des voisines", () => {
    const { exactes, voisines } = classerEntrees("https://exemple.fr", [
      entree("a", "camille", ["https://exemple.fr/connexion"]),
      entree("b", "paul", ["https://login.exemple.fr"]),
      entree("c", "zoe", ["https://exemple.fr:8443"]),
      entree("d", "alix", ["https://exemple.fr", "https://autre.fr"]),
    ]);
    assert.deepEqual(
      exactes.map((e) => e.id),
      ["d", "a"],
    );
    assert.deepEqual(
      voisines.map((e) => e.id).sort(),
      ["b", "c"],
    );
  });

  it("ordonne par nom d'utilisateur puis par titre, de façon stable", () => {
    const url = ["https://exemple.fr"];
    const { exactes } = classerEntrees("https://exemple.fr", [
      entree("3", "Zoe", url),
      entree("1", "alix", url),
      entree("2", "Camille", url),
    ]);
    assert.deepEqual(
      exactes.map((e) => e.username),
      ["alix", "Camille", "Zoe"],
    );
  });

  it("survit à des entrées mal formées sans lever, et les écarte", () => {
    const { exactes, voisines } = classerEntrees("https://exemple.fr", [
      null,
      {},
      { id: "x", urls: "pas un tableau" },
      { id: "y", urls: ["https://exemple.fr"] },
    ]);
    assert.deepEqual(
      exactes.map((e) => e.id),
      ["y"],
    );
    // Ni exactes, ni voisines : une entrée sans URL exploitable n'a aucun rapport
    // visible avec cette page, et l'annoncer comme « voisine » serait faux.
    assert.equal(voisines.length, 0);
  });

  it("ne range dans les voisines que ce qui a un rapport visible avec l'hôte", () => {
    // Le coffre entier arrive — `ListArgs` n'a pas de champ d'origine — et la
    // fenêtre ne doit pas afficher tout le coffre sous « entrées voisines ».
    const { exactes, voisines } = classerEntrees("https://exemple.fr", [
      entree("a", "camille", ["https://exemple.fr"]),
      entree("b", "paul", ["https://guichet.exemple.fr"]),
      entree("c", "zoe", ["https://exemple.fr:8443"]),
      entree("d", "alix", ["https://banque-sans-rapport.fr"]),
      entree("e", "rene", ["https://exemple.fr.malveillant.net"]),
      entree("f", "sam", ["exemple.fr"]),
    ]);
    assert.deepEqual(
      exactes.map((e) => e.id),
      ["a"],
    );
    assert.deepEqual(
      voisines.map((e) => e.id).sort(),
      ["b", "c"],
    );
  });

  it("rend deux paniers vides quand l'agent n'a rien renvoyé", () => {
    for (const valeur of [undefined, null, "rien", 5]) {
      const r = classerEntrees("https://exemple.fr", valeur);
      assert.deepEqual(r, { exactes: [], voisines: [] });
    }
  });
});

describe("relation de voisinage, qui n'autorise rien", () => {
  const page = "https://exemple.fr";

  it("reconnaît un sous-domaine, dans les deux sens", () => {
    assert.ok(estVoisine(page, "https://guichet.exemple.fr"));
    assert.ok(estVoisine("https://guichet.exemple.fr", "https://exemple.fr"));
    assert.ok(estVoisine(page, "https://a.b.exemple.fr"));
  });

  it("reconnaît un autre port du même hôte", () => {
    assert.ok(estVoisine(page, "https://exemple.fr:8443"));
    assert.ok(estVoisine(page, "http://exemple.fr"));
  });

  it("ne reconnaît pas le suffixe trompeur, qui est tout l'enjeu", () => {
    assert.ok(!estVoisine(page, "https://exemple.fr.malveillant.net"));
    assert.ok(!estVoisine(page, "https://malveillant-exemple.fr"));
    assert.ok(!estVoisine(page, "https://exemple.frais"));
    assert.ok(!estVoisine(page, "https://autre.fr"));
  });

  it("ne calcule aucun domaine enregistrable", () => {
    // Deux domaines distincts sous le même suffixe public ne sont pas voisins :
    // aucune Public Suffix List n'est consultée, et c'est délibéré.
    assert.ok(!estVoisine("https://exemple.co.uk", "https://autre.co.uk"));
  });

  it("ne dit jamais qu'une origine est voisine d'elle-même", () => {
    assert.ok(!estVoisine(page, "https://exemple.fr"));
    assert.ok(!estVoisine(page, "https://exemple.fr/connexion"));
  });

  it("refuse tout sur une entrée inexploitable", () => {
    for (const url of ["", "exemple.fr", "pas une url", null]) {
      assert.ok(!estVoisine(page, url), String(url));
    }
    assert.ok(!estVoisine(null, "https://exemple.fr"));
  });
});

describe("accord avec le décideur, `sidvault_agent::origin`", () => {
  /*
   * Ces vecteurs sont ceux du tableau adverse de
   * `crates/sidvault-agent/src/origin.rs`, transposés ici.
   *
   * L'objet n'est pas de refaire le travail de l'agent : la décision est la
   * sienne, et un bogue de ce module ne livre aucun secret. L'objet est de
   * **détecter un désaccord avant l'intégration**. Un désaccord permissif
   * — l'extension propose, l'agent refuse — se voit comme un bouton qui échoue
   * toujours. Un désaccord restrictif — l'extension se tait, l'agent aurait
   * rempli — se voit comme une fonction manquante que personne ne sait
   * expliquer. Les deux sont des défauts, et les deux se trouvent ici.
   */
  const ENREGISTREE = "https://github.com";

  it("refuse chaque origine hostile du tableau de l'agent", () => {
    const hostiles = [
      "https://evil-github.com",
      "https://github-com.evil.net",
      "https://github.com.evil.net",
      "https://githubb.com",
      "https://github.co",
      "https://notgithub.com",
      "https://github.net",
      "https://xn--github-8va.com",
      "https://login.github.com",
      "https://a.b.github.com",
      "http://github.com",
      "https://github.com:80",
      "https://github.com:8443",
      // L'hôte réel est le dernier, jamais le premier : cette URL est une page
      // de `evil.net`, et l'origine que l'extension en tire est `evil.net`.
      "https://github.com@evil.net",
    ];
    for (const hostile of hostiles) {
      const examen = origineDeLOnglet(hostile);
      const propose = examen.remplissable && correspondExactement(examen.origine, ENREGISTREE);
      assert.equal(propose, false, `origine hostile proposée au remplissage : ${hostile}`);
    }
  });

  it("propose chaque forme légitime du tableau de l'agent", () => {
    for (const legitime of [
      "https://github.com",
      "https://GitHub.com",
      "https://GITHUB.COM",
      "https://github.com:443",
      "https://github.com.",
      "https://GitHub.Com.",
      "https://github.com/login?next=%2F#form",
      /*
       * Celle-ci mérite d'être ici plutôt que parmi les hostiles, et la nuance
       * n'est pas une subtilité gratuite. Le tableau adverse de l'agent la range
       * du côté hostile, à juste titre : pour l'agent, cette chaîne est une
       * **origine déclarée**, et une origine ne porte pas d'identifiant
       * d'utilisateur — l'analyser laxistement serait la faille.
       *
       * Ce que l'extension reçoit n'est pas une origine déclarée mais l'**URL de
       * l'onglet**, dont le navigateur a déjà établi l'origine réelle :
       * `https://evil.net@github.com` est une page de `github.com`, `evil.net`
       * n'y étant qu'un nom d'utilisateur. L'extension en tire donc
       * `https://github.com`, ce qui est exact, et le remplissage est légitime.
       * Les deux côtés sont d'accord ; ils ne reçoivent simplement pas la même
       * chose, ce que la table d'asymétrie de `origin.rs` énonce déjà.
       */
      "https://evil.net@github.com",
    ]) {
      const examen = origineDeLOnglet(legitime);
      assert.equal(examen.remplissable, true, legitime);
      assert.ok(
        correspondExactement(examen.origine, ENREGISTREE),
        `forme légitime non proposée : ${legitime}`,
      );
    }
  });

  it("accepte les mêmes URLs enregistrées que l'agent", () => {
    for (const stockee of [
      "https://github.com",
      "https://github.com/",
      "https://github.com/login",
      "https://github.com/login?next=%2F#form",
      "https://github.com:443/login",
      "https://GitHub.COM/Login",
      "https://github.com./login",
      "  https://github.com/login  ",
    ]) {
      assert.ok(correspondExactement("https://github.com", stockee), stockee);
    }
  });

  it("écarte les mêmes URLs enregistrées inexploitables que l'agent", () => {
    for (const stockee of ["", "   ", "pas une url", "github.com", "otpauth://totp/GitHub"]) {
      assert.equal(origineDUrlStockee(stockee), null, stockee);
    }
  });

  it("traite les littéraux IP comme l'agent", () => {
    assert.ok(correspondExactement("https://127.0.0.1", "https://127.0.0.1/x"));
    assert.ok(!correspondExactement("https://127.0.0.1", "https://127.0.0.2"));
    assert.ok(correspondExactement("https://[::1]", "https://[::1]/admin"));
    assert.ok(!correspondExactement("https://[::1]", "https://[::2]"));
    assert.ok(!correspondExactement("https://[::1]:8443", "https://[::1]"));
  });

  it("n'envoie jamais autre chose qu'une origine nue", () => {
    // L'agent refuse une origine déclarée portant le moindre chemin, même
    // réduit à « / », une requête ou un fragment. Ce que l'extension envoie est
    // toujours `origineDeLOnglet(...).origine`, et ce test épingle sa forme.
    for (const url of [
      "https://exemple.fr/connexion?x=1#bas",
      "https://exemple.fr:8443/a/b/c",
      "https://exemple.fr",
      "https://utilisateur:motdepasse@exemple.fr/x",
    ]) {
      const { origine } = origineDeLOnglet(url);
      assert.match(origine, /^https:\/\/[a-z0-9.\-[\]:]+$/, url);
      assert.equal(origine.includes("?"), false, url);
      assert.equal(origine.includes("#"), false, url);
      assert.equal(origine.includes("@"), false, url);
      assert.equal(origine.split("/").length, 3, url);
    }
  });
});
