/*
 * La couture : le transport réel et son faux.
 *
 * Le point le plus important de ce fichier est le premier bloc. `sidvault-proxy`
 * n'existe pas ; ce qui compte est donc que son absence produise une erreur
 * nommée et affichable, jamais un silence ni des données inventées.
 */

import { strict as assert } from "node:assert";
import { readdirSync, readFileSync } from "node:fs";
import { describe, it } from "node:test";

import {
  ECHECS,
  ETATS,
  REQUETES,
  COUTURE_A_VALIDER,
  texteEchec,
  texteEchecRemplissage,
} from "../src/commun/protocole.js";
import { creerTransportFactice } from "../src/arriere-plan/transport-factice.js";

/* ------------------------------------------------------------------ *
 * Faux `chrome.runtime` pour exercer le transport natif hors navigateur
 * ------------------------------------------------------------------ */

/**
 * @param {(port: object) => void} comportement ce que fait le faux port une fois
 *   créé : se déconnecter, répondre, ou ne rien faire.
 */
function poserFauxChrome(comportement) {
  const ports = [];
  globalThis.chrome = {
    runtime: {
      lastError: undefined,
      connectNative(nom) {
        if (comportement === "leve") throw new Error("hôte introuvable");
        const port = {
          nom,
          envoyes: [],
          ecouteursMessage: [],
          ecouteursDeconnexion: [],
          onMessage: { addListener: (f) => port.ecouteursMessage.push(f) },
          onDisconnect: { addListener: (f) => port.ecouteursDeconnexion.push(f) },
          postMessage: (m) => port.envoyes.push(m),
          disconnect: () => {},
          recevoir: (trame) => port.ecouteursMessage.forEach((f) => f(trame)),
          couper: () => port.ecouteursDeconnexion.forEach((f) => f()),
        };
        ports.push(port);
        if (typeof comportement === "function") setTimeout(() => comportement(port), 0);
        return port;
      },
      getURL: () => "chrome-extension://essai/",
    },
  };
  return ports;
}

async function chargerTransport() {
  // Import dynamique : le module lit `chrome` à l'appel, mais le faux doit être
  // en place avant que le service worker réel ne soit jamais chargé.
  return await import("../src/arriere-plan/transport.js");
}

describe("transport natif — absence du relais", () => {
  it("échoue avec `relais-absent` quand l'hôte se déconnecte aussitôt", async () => {
    poserFauxChrome((port) => port.couper());
    const { creerTransportNatif, EchecTransport } = await chargerTransport();
    const t = creerTransportNatif({ delai: 500 });
    await assert.rejects(
      () => t.envoyer({ kind: REQUETES.statut }),
      (e) => {
        assert.ok(e instanceof EchecTransport);
        assert.equal(e.code, ECHECS.relaisAbsent);
        return true;
      },
    );
  });

  it("échoue avec `relais-absent` quand `connectNative` lève", async () => {
    poserFauxChrome("leve");
    const { creerTransportNatif } = await chargerTransport();
    const t = creerTransportNatif({ delai: 500 });
    await assert.rejects(() => t.envoyer({ kind: REQUETES.statut }), { code: ECHECS.relaisAbsent });
  });

  it("dit en français ce qui manque, et nomme le relais", async () => {
    const texte = texteEchec(ECHECS.relaisAbsent);
    assert.match(texte, /sidvault-proxy/);
    assert.match(texte, /n'est pas install/);
  });

  it("échoue avec `relais-muet` quand rien ne répond dans le délai", async () => {
    poserFauxChrome(() => {});
    const { creerTransportNatif } = await chargerTransport();
    const t = creerTransportNatif({ delai: 40 });
    await assert.rejects(() => t.envoyer({ kind: REQUETES.statut }), { code: ECHECS.relaisMuet });
  });

  it("distingue une interruption d'une absence, sans lire le texte de `lastError`", async () => {
    const ports = poserFauxChrome(() => {});
    const { creerTransportNatif } = await chargerTransport();
    const t = creerTransportNatif({ delai: 2000 });

    // Première requête servie : le relais a donc bien démarré une fois.
    const premiere = t.envoyer({ kind: REQUETES.statut });
    await new Promise((r) => setTimeout(r, 5));
    const port = ports[0];
    port.recevoir({ id: port.envoyes[0].id, ok: true, kind: "Status", state: ETATS.verrouille });
    assert.equal((await premiere).ok, true);

    // Seconde requête, puis coupure : c'est une interruption, pas une absence.
    // La distinction ne repose sur aucun texte d'erreur du navigateur, qui est
    // en anglais et n'est pas un contrat.
    const seconde = t.envoyer({ kind: REQUETES.listerEntrees });
    await new Promise((r) => setTimeout(r, 5));
    port.couper();
    await assert.rejects(() => seconde, { code: ECHECS.relaisInterrompu });
  });
});

describe("transport natif — trames", () => {
  it("envoie la requête sous la forme attendue par le relais", async () => {
    const ports = poserFauxChrome((port) => {
      const envoye = port.envoyes[0];
      port.recevoir({ id: envoye.id, ok: true, kind: "Status", state: ETATS.verrouille });
    });
    const { creerTransportNatif } = await chargerTransport();
    const t = creerTransportNatif({ delai: 1000 });
    const trame = await t.envoyer({ kind: REQUETES.statut, args: { x: 1 } });
    assert.equal(trame.ok, true);
    assert.equal(trame.state, ETATS.verrouille);

    const envoye = ports[0].envoyes[0];
    assert.equal(envoye.kind, "Status");
    assert.deepEqual(envoye.args, { x: 1 });
    assert.equal(typeof envoye.id, "number");
    assert.equal(envoye.pont, 1);
  });

  it("corrèle les réponses, même arrivées dans le désordre", async () => {
    const ports = poserFauxChrome(() => {});
    const { creerTransportNatif } = await chargerTransport();
    const t = creerTransportNatif({ delai: 1000 });
    const a = t.envoyer({ kind: REQUETES.statut });
    const b = t.envoyer({ kind: REQUETES.listerEntrees });
    await new Promise((r) => setTimeout(r, 5));
    const [p] = ports;
    const [ida, idb] = p.envoyes.map((m) => m.id);
    p.recevoir({ id: idb, ok: true, kind: "Entries", entries: [] });
    p.recevoir({ id: ida, ok: true, kind: "Status", state: ETATS.deverrouille });
    assert.equal((await a).kind, "Status");
    assert.equal((await b).kind, "Entries");
  });

  it("distribue aux abonnés les trames sans identifiant, qui sont les événements", async () => {
    const ports = poserFauxChrome(() => {});
    const { creerTransportNatif } = await chargerTransport();
    const t = creerTransportNatif({ delai: 1000 });
    const vus = [];
    t.surEvenement((e) => vus.push(e));
    t.envoyer({ kind: REQUETES.statut }).catch(() => {});
    await new Promise((r) => setTimeout(r, 5));
    ports[0].recevoir({ event: "StateChanged", state: ETATS.verrouille });
    assert.deepEqual(vus, [{ event: "StateChanged", state: ETATS.verrouille }]);
    t.fermer();
  });

  it("nomme ce qui reste à valider, et rien de plus", () => {
    // `FillCredential` existait dans une version antérieure de cette liste. Il
    // en est sorti le jour où le message est apparu dans `sidvault-proto` : une
    // liste de couture qui garde un message déjà livré ferait douter des autres.
    assert.deepEqual([...COUTURE_A_VALIDER], ["OpenDesktopWindow"]);
    assert.equal(COUTURE_A_VALIDER.includes(REQUETES.remplirIdentifiant), false);
  });
});

describe("transport de démonstration", () => {
  it("démarre verrouillé et refuse la liste des entrées", async () => {
    const t = creerTransportFactice();
    const statut = await t.envoyer({ kind: REQUETES.statut });
    assert.equal(statut.state, ETATS.verrouille);
    const entrees = await t.envoyer({ kind: REQUETES.listerEntrees, args: {} });
    assert.equal(entrees.ok, false);
    assert.equal(entrees.error, "VaultLocked");
  });

  it("se déverrouille sur demande de fenêtre native, sans jamais recevoir de secret", async () => {
    const t = creerTransportFactice();
    const demande = await t.envoyer({ kind: REQUETES.fenetreDeverrouillage, args: {} });
    assert.equal(demande.ok, true);
    await new Promise((r) => setTimeout(r, 600));
    const statut = await t.envoyer({ kind: REQUETES.statut });
    assert.equal(statut.state, ETATS.deverrouille);
  });

  async function ouvert() {
    const t = creerTransportFactice({ etat: ETATS.deverrouille });
    return t;
  }

  it("ne renvoie jamais de mot de passe dans les métadonnées", async () => {
    const t = await ouvert();
    const r = await t.envoyer({ kind: REQUETES.listerEntrees, args: {} });
    assert.ok(r.entries.length >= 3);
    for (const e of r.entries) {
      assert.equal(Object.hasOwn(e, "_motDePasse"), false);
      assert.equal(JSON.stringify(e).includes("cheval"), false);
    }
  });

  it("répond à `FillCredential` dans la forme que l'agent emploie vraiment", async () => {
    // `Response::Secret(RevealedSecret { field, value, username })` — la même
    // forme que `RevealSecret`, `username` étant renseigné pour ce message-là
    // seulement. Le mot de passe est dans `value`, pas dans un champ inventé.
    const t = await ouvert();
    const r = await t.envoyer({
      kind: REQUETES.remplirIdentifiant,
      args: {
        origin: "https://demo.sidvault.invalid",
        top_origin: "https://demo.sidvault.invalid",
        id: "11111111111111111111111111111111",
      },
    });
    assert.equal(r.ok, true);
    assert.equal(r.kind, "Secret");
    assert.equal(r.field, "Password");
    assert.equal(typeof r.value, "string");
    assert.ok(r.value.length > 0);
    assert.equal(typeof r.username, "string");
  });

  it("refuse `FillCredential` sur une autre origine — c'est la défense anti-hameçonnage", async () => {
    const t = await ouvert();
    for (const origine of [
      "https://autre.invalid",
      "http://demo.sidvault.invalid",
      "https://demo.sidvault.invalid:8443",
      "https://demo.sidvault.invalid.malveillant.net",
      "https://guichet.demo.sidvault.invalid",
      "",
      "pas une origine",
    ]) {
      const r = await t.envoyer({
        kind: REQUETES.remplirIdentifiant,
        args: { origin: origine, top_origin: origine, id: "11111111111111111111111111111111" },
      });
      assert.equal(r.ok, false, origine);
      // La **même** erreur pour toutes les raisons de refus, comme l'agent :
      // une page hostile ne cartographie pas la règle par essais successifs.
      assert.equal(r.error, "ClientNotAllowed", origine);
    }
  });

  it("refuse un cadre d'origine tierce, même quand l'entrée correspond au cadre", async () => {
    // Règle 7 de `sidvault_agent::origin`, et le cas qu'elle existe pour couvrir :
    // le formulaire est bien celui du bon site, l'entrée est bien la bonne, et
    // pourtant l'utilisateur lit une autre adresse dans sa barre d'adresse.
    const t = await ouvert();
    const r = await t.envoyer({
      kind: REQUETES.remplirIdentifiant,
      args: {
        origin: "https://demo.sidvault.invalid",
        top_origin: "https://malveillant.invalid",
        id: "11111111111111111111111111111111",
      },
    });
    assert.equal(r.ok, false);
    assert.equal(r.error, "ClientNotAllowed");
  });

  it("refuse aussi quand le sommet est un sous-domaine du cadre", async () => {
    const t = await ouvert();
    for (const sommet of [
      "https://guichet.demo.sidvault.invalid",
      "https://demo.sidvault.invalid:8443",
      "http://demo.sidvault.invalid",
    ]) {
      const r = await t.envoyer({
        kind: REQUETES.remplirIdentifiant,
        args: {
          origin: "https://demo.sidvault.invalid",
          top_origin: sommet,
          id: "11111111111111111111111111111111",
        },
      });
      assert.equal(r.ok, false, sommet);
      assert.equal(r.error, "ClientNotAllowed", sommet);
    }
  });

  it("refuse une origine de premier niveau absente, plutôt que de la supposer", async () => {
    // Supposer que l'absence vaut « même origine » offrirait un contournement
    // gratuit de la règle précédente, consistant à omettre le champ.
    const t = await ouvert();
    for (const args of [
      { origin: "https://demo.sidvault.invalid", id: "11111111111111111111111111111111" },
      {
        origin: "https://demo.sidvault.invalid",
        top_origin: "",
        id: "11111111111111111111111111111111",
      },
      {
        origin: "https://demo.sidvault.invalid",
        top_origin: null,
        id: "11111111111111111111111111111111",
      },
    ]) {
      const r = await t.envoyer({ kind: REQUETES.remplirIdentifiant, args });
      assert.equal(r.ok, false, JSON.stringify(args));
      assert.equal(r.error, "ClientNotAllowed", JSON.stringify(args));
    }
  });

  it("refuse `FillCredential` sur un coffre verrouillé", async () => {
    const t = creerTransportFactice();
    const r = await t.envoyer({
      kind: REQUETES.remplirIdentifiant,
      args: {
        origin: "https://demo.sidvault.invalid",
        top_origin: "https://demo.sidvault.invalid",
        id: "11111111111111111111111111111111",
      },
    });
    assert.equal(r.error, "VaultLocked");
  });

  it("laisse `ListEntries` inchangé sans origine déclarée, comme l'agent réel", async () => {
    const t = await ouvert();
    const sans = await t.envoyer({
      kind: REQUETES.listerEntrees,
      args: { folder: null, tag: null, search: null },
    });
    assert.equal(sans.ok, true);
    assert.ok(sans.entries.length >= 3);
    // Aucun rapport d'origine calculé quand rien n'a été déclaré — exactement
    // le comportement livré avant ce champ.
    for (const e of sans.entries) {
      assert.equal(Object.hasOwn(e, "origin_match"), false, e.id);
    }
    const urls = sans.entries.flatMap((e) => e.urls);
    assert.ok(urls.some((u) => u.startsWith("https://guichet.demo.sidvault.invalid")));
  });

  it("filtre `ListEntries` par origine, comme `sidvault_agent::actor::handle_list_entries`", async () => {
    const t = await ouvert();
    const reponse = await t.envoyer({
      kind: REQUETES.listerEntrees,
      args: { origin: "https://demo.sidvault.invalid" },
    });
    assert.equal(reponse.ok, true);
    const parId = Object.fromEntries(reponse.entries.map((e) => [e.id, e]));

    // Les deux comptes de démonstration ont une URL de cette origine exacte.
    assert.equal(parId["11111111111111111111111111111111"]?.origin_match, "Exact");
    assert.equal(parId["22222222222222222222222222222222"]?.origin_match, "Exact");
    // Le troisième n'a qu'un sous-domaine : voisin, jamais exact.
    assert.equal(parId["33333333333333333333333333333333"]?.origin_match, "Neighbor");
    assert.equal(reponse.entries.length, 3, "aucune entrée sans rapport ne doit apparaître");
  });

  it("ne rend jamais le coffre entier pour une origine sans rapport", async () => {
    const t = await ouvert();
    const reponse = await t.envoyer({
      kind: REQUETES.listerEntrees,
      args: { origin: "https://sans-rapport.invalid" },
    });
    assert.equal(reponse.ok, true);
    assert.deepEqual(reponse.entries, []);
  });

  /** Brouillon d'entrée, dans la forme de `sidvault_proto::message::EntryDraft`. */
  function brouillon(surcharges = {}) {
    return {
      id: null,
      kind: "Login",
      title: "essai.invalid",
      username: "camille",
      urls: ["https://essai.invalid"],
      folder: null,
      tags: [],
      secret: { password: "un-mot-de-passe", note: null, totp: null },
      ...surcharges,
    };
  }

  it("crée puis remplit une entrée pour une origine nouvelle", async () => {
    const t = await ouvert();
    const cree = await t.envoyer({ kind: REQUETES.creerEntree, args: brouillon() });
    assert.equal(cree.ok, true);
    const rempli = await t.envoyer({
      kind: REQUETES.remplirIdentifiant,
      args: { origin: "https://essai.invalid", top_origin: "https://essai.invalid", id: cree.id },
    });
    assert.equal(rempli.username, "camille");
    assert.equal(rempli.value, "un-mot-de-passe");
  });

  it("remplace l'entrée entière sur `UpdateEntry`, graine TOTP comprise", async () => {
    // Le comportement de `sidvault_agent::actor::handle_upsert`, reproduit ici
    // exprès. C'est **la raison** pour laquelle l'extension ne met pas à jour une
    // entrée existante : elle ne peut pas relire la note ni la graine, donc elle
    // les détruirait. Ce test est la preuve du danger, pas de la fonction.
    const t = await ouvert();
    const avant = await t.envoyer({ kind: REQUETES.listerEntrees, args: {} });
    const cible = avant.entries.find((e) => e.id === "11111111111111111111111111111111");
    assert.equal(cible.has_totp, true, "l'entrée de départ porte bien une graine");

    await t.envoyer({
      kind: REQUETES.majEntree,
      args: brouillon({
        id: "11111111111111111111111111111111",
        title: cible.title,
        username: cible.username,
        urls: cible.urls,
        secret: { password: "nouveau", note: null, totp: null },
      }),
    });

    const apres = await t.envoyer({ kind: REQUETES.listerEntrees, args: {} });
    const memes = apres.entries.filter((e) => e.id === "11111111111111111111111111111111");
    assert.equal(memes.length, 1, "aucun doublon");
    assert.equal(memes[0].has_totp, false, "la graine TOTP a bien été détruite par le remplacement");

    const rempli = await t.envoyer({
      kind: REQUETES.remplirIdentifiant,
      args: {
        origin: "https://demo.sidvault.invalid",
        top_origin: "https://demo.sidvault.invalid",
        id: "11111111111111111111111111111111",
      },
    });
    assert.equal(rempli.value, "nouveau");
  });

  it("refuse un message qu'il ne connaît pas plutôt que d'acquiescer", async () => {
    const t = await ouvert();
    const r = await t.envoyer({ kind: "RevealSecret", args: { id: "1" } });
    assert.equal(r.ok, false);
    assert.equal(r.error, ECHECS.messageInconnu);
  });

  it("se déclare comme maquette, ce que la fenêtre affiche", async () => {
    assert.equal(creerTransportFactice().maquette, true);
  });
});

describe("textes d'échec", () => {
  it("traduisent chaque code du pont", () => {
    for (const code of Object.values(ECHECS)) {
      assert.ok(texteEchec(code).length > 0, code);
    }
  });

  /**
   * Chaque code d'échec que le relais peut émettre doit avoir sa phrase ici.
   *
   * Ce test lit la source Rust du relais plutôt qu'une liste recopiée, parce
   * que c'est exactement la dérive qui s'est produite : le relais a gagné cinq
   * codes, l'extension ne les connaissait pas, et `texteEchec` rendait pour
   * chacun « pour une raison que cette extension ne sait pas nommer » — alors
   * que « l'agent ne tourne pas » et « cette extension n'est pas autorisée »
   * appellent deux gestes différents de la part de l'utilisateur. Une liste
   * recopiée aurait laissé la même dérive se reproduire en silence.
   */
  it("nomment chaque code que le relais peut émettre", () => {
    const racineRelais = new URL("../../crates/sidvault-proxy/src/", import.meta.url);
    const sources = readdirSync(racineRelais).filter((f) => f.endsWith(".rs"));
    assert.ok(sources.length > 0, "aucune source du relais trouvée");

    const generique = texteEchec("code-qui-n-existe-pas");
    const codes = new Set();
    for (const fichier of sources) {
      const texte = readFileSync(new URL(fichier, racineRelais), "utf8");
      for (const trouve of texte.matchAll(/"([a-z]+(?:-[a-z]+)+)"/g)) {
        codes.add(trouve[1]);
      }
    }

    // Tous les littéraux en minuscules-avec-tirets ne sont pas des codes
    // d'échec : le relais y nomme aussi des champs et son propre canal. On ne
    // vérifie donc que ceux que le pont peut renvoyer comme échec, listés dans
    // `ECHECS` ou déjà traduits — et l'on exige qu'aucun code du relais
    // ressemblant à un échec ne tombe sur la phrase générique.
    const suspects = [...codes].filter(
      (c) => /^(agent|appelant|relais|pont|reponse|message)-/.test(c),
    );
    assert.ok(suspects.length >= 5, `trop peu de codes détectés : ${suspects}`);
    for (const code of suspects) {
      assert.notEqual(
        texteEchec(code),
        generique,
        `le relais peut émettre « ${code} » et l'extension n'a pas de phrase pour lui`,
      );
    }
  });

  it("traduisent chaque `ErrorKind` de l'agent", () => {
    for (const code of [
      "ProtocolVersionMismatch",
      "MalformedFrame",
      "ClientNotAllowed",
      "InvalidCredentials",
      "NoVault",
      "VaultLocked",
      "EntryNotFound",
      "InvalidGeneratorParams",
      "Internal",
    ]) {
      assert.ok(texteEchec(code).length > 0, code);
    }
  });

  it("disent d'un refus de remplissage ce que l'agent en dit, et pas plus", () => {
    // L'agent regroupe ses **quatre** raisons de refus d'origine sous
    // `ClientNotAllowed`, à dessein. Le texte doit donc nommer la cause probable
    // sans prétendre la connaître, et surtout ne pas affirmer que l'opération est
    // interdite à l'extension en général — ce que dirait le texte ordinaire.
    const refus = texteEchecRemplissage("ClientNotAllowed");
    assert.match(refus, /origine/i);
    assert.match(refus, /probable/i);
    assert.notEqual(refus, texteEchec("ClientNotAllowed"));

    // `EntryNotFound` couvre aussi « entrée sans mot de passe » côté agent.
    assert.match(texteEchecRemplissage("EntryNotFound"), /mot de passe/i);

    // Tout le reste retombe sur la table générale.
    assert.equal(texteEchecRemplissage("VaultLocked"), texteEchec("VaultLocked"));
    assert.equal(texteEchecRemplissage(ECHECS.relaisAbsent), texteEchec(ECHECS.relaisAbsent));
  });

  it("n'incorporent jamais le code inconnu dans la phrase rendue", () => {
    // Un code peut venir d'une réponse. Le recopier dans un texte affiché
    // reviendrait à afficher une valeur qu'on n'a pas choisie.
    const texte = texteEchec("mot-de-passe-de-camille");
    assert.equal(texte.includes("mot-de-passe-de-camille"), false);
    assert.ok(texte.length > 0);
  });
});
