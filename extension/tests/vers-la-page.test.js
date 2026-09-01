/*
 * La garde structurelle : pourquoi un secret **ne peut pas** partir vers une page.
 *
 * Le défaut corrigé par ce jalon n'était pas une faute de frappe, c'était une
 * forme de code qui rendait la faute possible : un envoi vers la page prenait le
 * message de son appelant, et l'un de ces messages portait un mot de passe. Le
 * remède n'est donc pas un commentaire d'avertissement, c'est un rétrécissement de
 * la surface — et ce fichier échoue si la surface s'élargit de nouveau.
 *
 * Il vérifie deux choses de nature différente :
 *
 *  1. **le constructeur de messages** refuse tout ce qui n'est pas l'un des trois
 *    sujets sans secret, et n'a aucun champ où un secret entrerait ;
 *  2. **la source elle-même**, parce qu'une garde qu'on peut contourner en
 *     appelant `chrome.tabs.sendMessage` à côté n'en est pas une. Le test lit
 *     `service.js` et exige qu'il n'existe qu'un seul appel, dans une seule
 *     fonction, qui passe par le constructeur avant d'envoyer.
 */

import { strict as assert } from "node:assert";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { describe, it } from "node:test";

import {
  MessageInterdit,
  SUJETS_CONSTRUCTIBLES,
  messagePourCadre,
} from "../src/arriere-plan/vers-la-page.js";
import {
  ETATS,
  GENRES,
  SUJETS_DE_CADRE,
  SUJETS_DE_PROPOSITION,
  SUJETS_DE_REMPLISSAGE_RAPIDE,
  SUJET_RECLAMATION,
} from "../src/commun/protocole.js";

const RACINE = fileURLToPath(new URL("..", import.meta.url));
const ORIGINE = "https://demo.sidvault.invalid";
const ENTREE = "11111111111111111111111111111111";
const JETON = "0123456789abcdef0123456789abcdef";

/** Retire les commentaires : ce fichier parle des instructions, pas des explications. */
function sansCommentaires(source) {
  return source
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .split(/\r?\n/)
    .filter((ligne) => !/^\s*\/\//.test(ligne))
    .join("\n");
}

function lireSource(relatif) {
  return sansCommentaires(readFileSync(path.join(RACINE, relatif), "utf8"));
}

/** Tous les fichiers `.js` de l'extension, tests exclus. */
function sourcesDeLExtension() {
  const trouves = [];
  const parcourir = (repertoire) => {
    for (const nom of readdirSync(repertoire)) {
      const complet = path.join(repertoire, nom);
      if (statSync(complet).isDirectory()) {
        if (nom === "tests" || nom === "node_modules") continue;
        parcourir(complet);
      } else if (nom.endsWith(".js")) {
        trouves.push(complet);
      }
    }
  };
  parcourir(RACINE);
  return trouves;
}

/**
 * Corps d'une fonction nommée, par appariement d'accolades.
 *
 * Rudimentaire à dessein : pas d'analyseur, pas de dépendance (docs/design.md §9).
 * Suffisant pour ce que le test affirme, et le test échoue bruyamment si la
 * fonction change de nom — ce qui est exactement le moment où il faut relire.
 */
function corpsDeLaFonction(source, declaration) {
  const debut = source.indexOf(declaration);
  assert.notEqual(debut, -1, `fonction introuvable : ${declaration}`);
  const ouvrante = source.indexOf("{", debut);
  assert.notEqual(ouvrante, -1);
  let profondeur = 0;
  for (let i = ouvrante; i < source.length; i += 1) {
    if (source[i] === "{") profondeur += 1;
    else if (source[i] === "}") {
      profondeur -= 1;
      if (profondeur === 0) return { debut, fin: i, texte: source.slice(debut, i + 1) };
    }
  }
  throw new Error(`accolade fermante introuvable pour ${declaration}`);
}

describe("constructeur de messages vers un cadre", () => {
  it("ne connaît que les quatre sujets sans secret", () => {
    assert.deepEqual([...SUJETS_CONSTRUCTIBLES].sort(), [...Object.values(SUJETS_DE_CADRE)].sort());
  });

  it("réveille l'invite d'enregistrement sans aucun champ, pas même une origine", () => {
    // Le gabarit le plus étroit du fichier : il n'a pas de champ, donc il n'a pas
    // de champ où un secret entrerait. Ce qu'il faut à l'invite — l'origine de la
    // saisie, le nom d'utilisateur — part en **réponse** à la réclamation du cadre
    // de premier niveau, jamais dans cet envoi.
    const message = messagePourCadre(SUJETS_DE_CADRE.proposition, {
      origineAttendue: ORIGINE,
      identifiant: "camille",
      motDePasse: "correct-cheval-batterie-agrafe",
      origine: ORIGINE,
    });

    assert.deepEqual(Object.keys(message), ["sujet"]);
    assert.equal(message.sujet, SUJETS_DE_CADRE.proposition);
    assert.equal(JSON.stringify(message).includes("correct-cheval-batterie-agrafe"), false);
    assert.equal(JSON.stringify(message).includes("camille"), false);
    assert.equal(Object.isFrozen(message), true);
  });

  it("refuse tout sujet hors liste, `remplir` en tête", () => {
    for (const sujet of [
      "remplir",
      "remplirCode",
      "poser",
      SUJET_RECLAMATION,
      "",
      "__proto__",
      "constructor",
      "toString",
      undefined,
      null,
      42,
    ]) {
      assert.throws(
        () => messagePourCadre(sujet, { origineAttendue: ORIGINE }),
        (echec) => {
          assert.ok(echec instanceof MessageInterdit, String(sujet));
          assert.equal(echec.motif, "sujet-hors-liste", String(sujet));
          return true;
        },
        String(sujet),
      );
    }
  });

  it("laisse tomber tout champ hors gabarit — un secret glissé n'arrive nulle part", () => {
    // Le test qui compte : même un appelant qui **tente** de faire passer un mot de
    // passe n'y arrive pas, parce que le gabarit ne recopie que ce qu'il nomme.
    const message = messagePourCadre(SUJETS_DE_CADRE.autoriser, {
      origineAttendue: ORIGINE,
      genre: GENRES.identifiant,
      idEntree: ENTREE,
      jeton: JETON,
      charge: { identifiant: "camille", motDePasse: "correct-cheval-batterie-agrafe" },
      motDePasse: "correct-cheval-batterie-agrafe",
      code: "112233",
      secret: "correct-cheval-batterie-agrafe",
    });

    assert.deepEqual(Object.keys(message).sort(), [
      "genre",
      "idEntree",
      "jeton",
      "origineAttendue",
      "sujet",
    ]);
    assert.equal(JSON.stringify(message).includes("correct-cheval-batterie-agrafe"), false);
    assert.equal(JSON.stringify(message).includes("112233"), false);
    assert.equal(Object.isFrozen(message), true);
  });

  it("ne laisse passer qu'une origine https canonique", () => {
    for (const origine of [
      "https://demo.sidvault.invalid",
      "https://demo.sidvault.invalid:8443",
      "https://127.0.0.1:8443",
      "https://[::1]:8443",
      "https://xn--pypal-4ve.com",
    ]) {
      assert.equal(messagePourCadre("sonder", { origineAttendue: origine }).origineAttendue, origine);
    }

    for (const origine of [
      "http://demo.sidvault.invalid",
      "https://demo.sidvault.invalid/connexion",
      "https://demo.sidvault.invalid?x=1",
      "https://utilisateur:motdepasse@demo.sidvault.invalid",
      "correct-cheval-batterie-agrafe",
      "https://demo.sidvault.invalid mot de passe",
      "",
      null,
      undefined,
      { origin: ORIGINE },
      `https://${"a".repeat(300)}`,
    ]) {
      assert.throws(
        () => messagePourCadre("sonder", { origineAttendue: origine }),
        { motif: "origine-hors-forme" },
        String(origine),
      );
    }
  });

  it("n'accepte comme identifiant d'entrée que la forme que l'agent produit", () => {
    // 32 chiffres hexadécimaux : `sidvault_agent::convert::entry_id_to_hex`.
    for (const id of [
      "",
      "trop-court",
      "correct-cheval-batterie-agrafe12",
      `${ENTREE}0`,
      ENTREE.slice(1),
      null,
      undefined,
    ]) {
      assert.throws(
        () =>
          messagePourCadre(SUJETS_DE_CADRE.autoriser, {
            origineAttendue: ORIGINE,
            genre: GENRES.identifiant,
            idEntree: id,
            jeton: JETON,
          }),
        { motif: "identifiant-hors-forme" },
        String(id),
      );
    }
  });

  it("n'accepte comme jeton que 32 chiffres hexadécimaux minuscules", () => {
    for (const jeton of ["", JETON.toUpperCase(), `${JETON}f`, "z".repeat(32), null]) {
      assert.throws(
        () =>
          messagePourCadre(SUJETS_DE_CADRE.autoriser, {
            origineAttendue: ORIGINE,
            genre: GENRES.identifiant,
            idEntree: ENTREE,
            jeton,
          }),
        { motif: "jeton-hors-forme" },
        String(jeton),
      );
    }
  });

  it("n'accepte comme genre que ceux de `GENRES`", () => {
    for (const genre of Object.values(GENRES)) {
      assert.equal(
        messagePourCadre(SUJETS_DE_CADRE.autoriser, {
          origineAttendue: ORIGINE,
          genre,
          idEntree: ENTREE,
          jeton: JETON,
        }).genre,
        genre,
      );
    }
    for (const genre of ["mot-de-passe", "tout", "", null, undefined]) {
      assert.throws(
        () =>
          messagePourCadre(SUJETS_DE_CADRE.autoriser, {
            origineAttendue: ORIGINE,
            genre,
            idEntree: ENTREE,
            jeton: JETON,
          }),
        { motif: "genre-hors-liste" },
        String(genre),
      );
    }
  });

  it("ne recopie jamais dans son refus la valeur refusée", () => {
    // Une exception se lit dans une console, et une trace de pile qui porte un
    // secret est une fuite.
    try {
      messagePourCadre("sonder", { origineAttendue: "correct-cheval-batterie-agrafe" });
      assert.fail("aurait dû lever");
    } catch (echec) {
      assert.equal(echec.message.includes("correct-cheval-batterie-agrafe"), false);
      assert.equal(String(echec.stack).includes("correct-cheval-batterie-agrafe"), false);
    }
  });
});

describe("la source ne permet pas de contourner la garde", () => {
  it("`chrome.tabs.sendMessage` n'est nommé que dans `service.js`", () => {
    for (const fichier of sourcesDeLExtension()) {
      const contenu = sansCommentaires(readFileSync(fichier, "utf8"));
      const occurrences = contenu.split("chrome.tabs.sendMessage").length - 1;
      const attendu = fichier.endsWith(path.join("arriere-plan", "service.js")) ? 2 : 0;
      assert.equal(
        occurrences,
        attendu,
        `${path.relative(RACINE, fichier)} nomme chrome.tabs.sendMessage ${occurrences} fois`,
      );
    }
  });

  it("les deux appels vivent dans `envoyerAuxCadres`, qui construit d'abord le message", () => {
    const source = lireSource(path.join("src", "arriere-plan", "service.js"));
    const fonction = corpsDeLaFonction(source, "async function envoyerAuxCadres");

    // Les deux appels — avec `frameId` et sans — sont dans cette fonction.
    assert.equal(fonction.texte.split("chrome.tabs.sendMessage").length - 1, 2);

    // Et le message envoyé ne peut être que celui que le gabarit a construit :
    // `messagePourCadre` est appelé avant, et le seul nom envoyé est `message`.
    const construction = fonction.texte.indexOf("messagePourCadre(");
    const premierEnvoi = fonction.texte.indexOf("chrome.tabs.sendMessage");
    assert.ok(construction !== -1 && construction < premierEnvoi);
    for (const appel of fonction.texte.matchAll(/chrome\.tabs\.sendMessage\(([^)]*)\)/g)) {
      const arguments_ = appel[1].split(",").map((a) => a.trim());
      assert.equal(arguments_[0], "tabId");
      assert.equal(arguments_[1], "message");
    }
  });

  it("aucune autre fonction de `service.js` ne parle à un cadre", () => {
    // Un second chemin vers la page, même bien intentionné, ferait retomber le
    // défaut. Tout passe par `envoyerAuxCadres`, donc par le gabarit.
    const source = lireSource(path.join("src", "arriere-plan", "service.js"));
    const appels = [...source.matchAll(/\benvoyerAuxCadres\s*\(/g)].length;
    assert.ok(appels >= 3, "les appelants légitimes sont bien là");
    const fonction = corpsDeLaFonction(source, "async function envoyerAuxCadres");
    const dehors = source.slice(0, fonction.debut) + source.slice(fonction.fin);
    assert.equal(dehors.includes("chrome.tabs.sendMessage"), false);
  });

  it("le service worker ne compose plus aucun message de page à la main", () => {
    // La forme fautive était un objet littéral `{ sujet: …, charge }` passé à
    // l'envoi. Il ne doit plus en exister, sous aucune forme.
    const source = lireSource(path.join("src", "arriere-plan", "service.js"));
    assert.equal(/sujet\s*:\s*"/.test(source), false, "un littéral de sujet subsiste");
    assert.equal(source.includes("charge"), false);
  });
});

describe("le script de contenu et le vocabulaire partagé", () => {
  const contenu = lireSource(path.join("src", "contenu", "contenu.js"));

  it("emploie exactement les mêmes littéraux que `protocole.js`", () => {
    // Un script de contenu ne peut pas être un module ES : les constantes y sont
    // recopiées. Ce test est ce qui empêche la recopie de dériver.
    for (const [nom, valeur] of [
      ["SUJET_AUTORISER", SUJETS_DE_CADRE.autoriser],
      ["SUJET_RECLAMATION", SUJET_RECLAMATION],
      ["SUJET_PROPOSITION", SUJETS_DE_CADRE.proposition],
      ["SUJET_CAPTURER", SUJETS_DE_PROPOSITION.capturer],
      ["SUJET_CONFIRMER", SUJETS_DE_PROPOSITION.confirmer],
      ["SUJET_RETIRER", SUJETS_DE_PROPOSITION.retirer],
      ["SUJET_RECLAMER_PROPOSITION", SUJETS_DE_PROPOSITION.reclamer],
      ["SUJET_ENREGISTRER", SUJETS_DE_PROPOSITION.enregistrer],
      ["SUJET_ABANDONNER", SUJETS_DE_PROPOSITION.abandonner],
      ["GENRE_IDENTIFIANT", GENRES.identifiant],
      ["GENRE_CODE_UNIQUE", GENRES.codeUnique],
      ["SUJET_CANDIDATS_RAPIDE", SUJETS_DE_REMPLISSAGE_RAPIDE.candidats],
      ["SUJET_DEVERROUILLER_RAPIDE", SUJETS_DE_REMPLISSAGE_RAPIDE.deverrouiller],
      ["SUJET_REMPLIR_RAPIDE", SUJETS_DE_REMPLISSAGE_RAPIDE.remplir],
      // Pas un sujet, mais le même risque de dérive : c'est le seul autre
      // littéral que ce fichier partage avec `protocole.js`, et il décide si la
      // bulle de remplissage rapide propose des entrées ou un déverrouillage.
      ["ETAT_DEVERROUILLE", ETATS.deverrouille],
    ]) {
      assert.ok(
        new RegExp(`const ${nom} = "${valeur}";`).test(contenu),
        `contenu.js ne définit pas ${nom} = "${valeur}"`,
      );
    }
    assert.ok(contenu.includes('"sonder"'), "le sujet `sonder` est reconnu");
    assert.ok(contenu.includes('message.sujet === "diagnostic"'));

    // Et les deux sujets porteurs de secret de l'ancienne forme ont disparu du
    // script de contenu : il ne saurait plus les recevoir même si on les envoyait.
    assert.equal(contenu.includes('"remplirCode"'), false);
    assert.equal(/case "remplir"/.test(contenu), false);
  });

  it("ne lit aucun secret dans un message venu du service worker", () => {
    // L'ancienne forme lisait `message.charge` et `message.code`. Un secret ne
    // vient plus que de la **réponse** à `reclamerSecret`.
    for (const lecture of ["message.charge", "message.code", "message.motDePasse", "message.secret"]) {
      assert.equal(contenu.includes(lecture), false, lecture);
    }
    assert.ok(contenu.includes("reponse.motDePasse"), "le secret vient de la réponse");
    assert.ok(contenu.includes("reponse.code"));
  });

  it("confie la saisie dans la portée de l'événement `submit`, jamais depuis un minuteur", () => {
    /*
     * **Le défaut corrigé par ce jalon tient dans un `setTimeout`.** Le relevé des
     * champs était bon ; ce qui suivait ne l'était pas : un tour de boucle plus
     * tard, la page avait navigué et le script de contenu n'existait plus. Ce test
     * lit l'écouteur de `submit` et exige qu'il n'y ait rien entre l'événement et
     * la remise de l'observation au service worker.
     */
    const debut = contenu.indexOf('"submit"');
    assert.notEqual(debut, -1, "l'écouteur de soumission a disparu");
    const fin = contenu.indexOf("\n  );", debut);
    assert.notEqual(fin, -1);
    const ecouteur = contenu.slice(debut, fin);

    assert.ok(ecouteur.includes("confierLaSaisie(false)"), "la saisie n'est plus confiée");
    assert.equal(ecouteur.includes("setTimeout"), false, "la saisie repart dans un minuteur");
  });

  it("ne retient aucune valeur de champ entre deux événements", () => {
    // L'ancienne forme gardait deux minutes de mot de passe saisi dans une variable
    // de module. Le tampon vit désormais dans le service worker, seul endroit qui
    // survive à la page, et il n'y en a plus qu'un.
    for (const nom of ["let tampon", "minuteurTampon", "VIE_DU_TAMPON"]) {
      assert.equal(contenu.includes(nom), false, nom);
    }
  });

  it("ne lit aucun mot de passe dans ce que le service worker lui répond sur l'invite", () => {
    // L'invite nomme une origine et propose un nom d'utilisateur. Le mot de passe
    // reste dans le service worker, et le clic le fait écrire de là.
    assert.equal(contenu.includes("proposition.motDePasse"), false);
    assert.ok(contenu.includes("proposition.origine"), "l'invite nomme l'origine de la saisie");
  });

  it("garde sa propre vérification d'origine sur chaque sujet qu'il accepte", () => {
    // Elle n'est pas redondante avec celle du service worker : une demande qui
    // n'aurait jamais dû être émise est un défaut même quand elle est refusée.
    assert.ok(contenu.includes("cadreAutorise(message.origineAttendue)"));
    assert.ok(
      /function cadreAutorise\([\s\S]*?origineAttendue === location\.origin/.test(contenu),
      "la comparaison porte sur location.origin",
    );
    assert.equal(contenu.includes("document.domain"), false);
  });
});
