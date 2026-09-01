/*
 * Détection des champs.
 *
 * Deux moitiés, comme le fichier qu'ils exercent :
 *
 *  - des cas construits à la main pour chaque règle et pour chaque piège connu ;
 *  - un relevé de **vrais** formulaires, capturé en pilotant l'extension dans
 *    Edge sur les pages de connexion réelles nommées dans
 *    `donnees/formulaires-reels.json`. Ces descripteurs n'ont pas été imaginés :
 *    ce sont les attributs que ces pages portaient au moment du relevé, et deux
 *    lacunes du détecteur ont été trouvées de cette façon plutôt qu'en devinant.
 */

import { strict as assert } from "node:assert";
import { describe, it } from "node:test";

import { champ, chargerModeleChamps, formulaire, formulairesReels } from "./aide.js";

const modele = chargerModeleChamps();
const { ROLES, MODES, classer, choisirCibles } = modele;

/** Nom du champ retenu pour un rôle, plutôt que son indice : plus lisible. */
function nomRetenu(descripteurs, indice) {
  return indice === null ? null : descripteurs[indice].nom;
}

describe("classement d'un champ isolé", () => {
  it("suit `autocomplete` avant tout le reste", () => {
    assert.equal(
      classer(champ({ type: "password", autocomplete: "current-password", nom: "nouveau" })).role,
      ROLES.motDePasseCourant,
    );
    assert.equal(
      classer(champ({ type: "password", autocomplete: "new-password", nom: "password" })).role,
      ROLES.motDePasseNouveau,
    );
    assert.equal(classer(champ({ autocomplete: "one-time-code", nom: "x" })).role, ROLES.codeUnique);
    assert.equal(classer(champ({ autocomplete: "username", nom: "zz" })).role, ROLES.identifiant);
    assert.equal(classer(champ({ autocomplete: "email", nom: "zz" })).role, ROLES.identifiant);
  });

  it("ignore `autocomplete=\"on\"` et `\"off\"`", () => {
    assert.equal(classer(champ({ type: "text", autocomplete: "off", nom: "login" })).source, "texte");
    assert.equal(classer(champ({ type: "text", autocomplete: "on", nom: "zz" })).role, ROLES.aucun);
  });

  it("lit un `autocomplete` composé de plusieurs jetons", () => {
    // Relevé tel quel sur Wikipédia et Fastmail.
    assert.equal(classer(champ({ nom: "wpName", autocomplete: "username webauthn" })).role, ROLES.identifiant);
  });

  it("prend un `type=password` pour le mot de passe courant par défaut", () => {
    const v = classer(champ({ type: "password", nom: "pw" }));
    assert.equal(v.role, ROLES.motDePasseCourant);
    assert.equal(v.source, "type");
  });

  it("reconnaît un mot de passe actuel nommé comme tel, dans un formulaire de changement", () => {
    assert.equal(classer(champ({ type: "password", nom: "oldPassword" })).role, ROLES.motDePasseCourant);
    assert.equal(classer(champ({ type: "password", nom: "mot_de_passe_actuel" })).role, ROLES.motDePasseCourant);
  });

  it("reconnaît un nouveau mot de passe et une confirmation sans `autocomplete`", () => {
    assert.equal(classer(champ({ type: "password", nom: "new_password" })).role, ROLES.motDePasseNouveau);
    const c = classer(champ({ type: "password", nom: "password_confirmation" }));
    assert.equal(c.role, ROLES.motDePasseNouveau);
    assert.equal(c.confirmation, true);
    assert.equal(classer(champ({ type: "password", nom: "password2" })).confirmation, true);
  });

  it("ne remplit jamais un champ invisible, désactivé ou en lecture seule", () => {
    for (const surcharge of [{ visible: false }, { interactif: false }]) {
      assert.equal(
        classer(champ({ type: "password", autocomplete: "current-password", ...surcharge })).role,
        ROLES.aucun,
        JSON.stringify(surcharge),
      );
    }
  });

  it("ignore les types inertes, `hidden` compris", () => {
    for (const type of ["hidden", "submit", "button", "checkbox", "radio", "file", "date"]) {
      assert.equal(classer(champ({ type, nom: "login" })).role, ROLES.aucun, type);
    }
  });

  it("ne prend pas un champ de recherche pour un identifiant", () => {
    assert.equal(classer(champ({ type: "search", nom: "q", placeholder: "Rechercher" })).role, ROLES.aucun);
    assert.equal(classer(champ({ type: "text", nom: "recherche" })).role, ROLES.aucun);
  });

  it("oppose son veto à un courriel qui n'est pas celui du compte", () => {
    assert.equal(classer(champ({ type: "email", nom: "newsletter_email" })).role, ROLES.aucun);
    assert.equal(
      classer(champ({ type: "email", autocomplete: "email", nom: "abonnement_courriel" })).role,
      ROLES.aucun,
    );
  });

  it("reconnaît un code à usage unique avant de le prendre pour un identifiant", () => {
    // Un champ nommé « code » ne doit pas devenir le nom d'utilisateur.
    assert.equal(classer(champ({ nom: "otp" })).role, ROLES.codeUnique);
    assert.equal(classer(champ({ nom: "code_de_verification" })).role, ROLES.codeUnique);
    assert.equal(classer(champ({ nom: "2fa_token", etiquette: "2fa" })).role, ROLES.codeUnique);
    assert.equal(
      classer(champ({ nom: "x", inputmode: "numeric", maxlength: 6 })).role,
      ROLES.codeUnique,
    );
  });

  it("lit les trois conventions de nommage sous un seul motif", () => {
    for (const nom of ["login_email", "login-email", "loginEmail", "LoginEmail"]) {
      assert.equal(classer(champ({ nom })).role, ROLES.identifiant, nom);
    }
  });

  it("retire les accents avant de comparer", () => {
    assert.equal(classer(champ({ placeholder: "Courriel ou identifiant" })).role, ROLES.identifiant);
    assert.equal(classer(champ({ etiquette: "Répéter le mot de passe", type: "password" })).confirmation, true);
  });

  it("ne coupe pas `2fa` en deux en normalisant", () => {
    assert.equal(modele.texteIndicatif({ nom: "2fa" }), "2fa");
    assert.equal(modele.texteIndicatif({ nom: "password2" }), "password 2");
    assert.equal(modele.texteIndicatif({ nom: "loginFmt" }), "login fmt");
  });

  it("ignore ce qui n'est pas un `input`", () => {
    assert.equal(classer(champ({ balise: "textarea", nom: "login" })).role, ROLES.aucun);
    assert.equal(classer(champ({ balise: "select", nom: "login" })).role, ROLES.aucun);
  });
});

describe("choix des cibles", () => {
  it("apparie identifiant et mot de passe d'un formulaire de connexion", () => {
    const d = formulaire(
      champ({ nom: "login", autocomplete: "username" }),
      champ({ nom: "password", type: "password", autocomplete: "current-password" }),
      champ({ nom: "commit", type: "submit" }),
    );
    const c = choisirCibles(d);
    assert.equal(c.mode, MODES.connexion);
    assert.equal(nomRetenu(d, c.identifiant), "login");
    assert.equal(nomRetenu(d, c.motDePasse), "password");
    assert.equal(c.confirmation, null);
  });

  it("ne mélange pas le formulaire de connexion et celui d'inscription", () => {
    const d = formulaire(
      champ({ formulaire: "f:inscription", nom: "email", type: "email", autocomplete: "email" }),
      champ({ formulaire: "f:inscription", nom: "new_password", type: "password", autocomplete: "new-password" }),
      champ({ formulaire: "f:connexion", nom: "login", autocomplete: "username" }),
      champ({ formulaire: "f:connexion", nom: "password", type: "password", autocomplete: "current-password" }),
    );
    const c = choisirCibles(d);
    assert.equal(c.mode, MODES.connexion);
    assert.equal(c.formulaire, "f:connexion");
    assert.equal(nomRetenu(d, c.identifiant), "login");
    assert.equal(nomRetenu(d, c.motDePasse), "password");
  });

  it("reconnaît une connexion en deux étapes et ne réclame pas de mot de passe", () => {
    const d = formulaire(
      champ({ nom: "loginfmt", type: "email" }),
      champ({ nom: "suivant", type: "submit" }),
    );
    const c = choisirCibles(d);
    assert.equal(c.mode, MODES.deuxEtapes);
    assert.equal(nomRetenu(d, c.identifiant), "loginfmt");
    assert.equal(c.motDePasse, null);
  });

  it("reconnaît la seconde étape, où seul le mot de passe est demandé", () => {
    const d = formulaire(champ({ nom: "passwd", type: "password", autocomplete: "current-password" }));
    const c = choisirCibles(d);
    assert.equal(c.mode, MODES.motDePasseSeul);
    assert.equal(c.identifiant, null);
    assert.equal(nomRetenu(d, c.motDePasse), "passwd");
  });

  it("remplit le nouveau mot de passe et sa confirmation, sur une inscription", () => {
    const d = formulaire(
      champ({ nom: "email", type: "email", autocomplete: "email" }),
      champ({ nom: "new_password", type: "password", autocomplete: "new-password" }),
      champ({ nom: "password_confirmation", type: "password", autocomplete: "new-password" }),
    );
    const c = choisirCibles(d);
    assert.equal(c.mode, MODES.nouveauMotDePasse);
    assert.equal(nomRetenu(d, c.motDePasse), "new_password");
    assert.equal(nomRetenu(d, c.confirmation), "password_confirmation");
  });

  it("sur un changement de mot de passe, remplit l'actuel et non le nouveau", () => {
    const d = formulaire(
      champ({ nom: "current_password", type: "password", autocomplete: "current-password" }),
      champ({ nom: "new_password", type: "password", autocomplete: "new-password" }),
      champ({ nom: "confirm_password", type: "password", autocomplete: "new-password" }),
    );
    const c = choisirCibles(d);
    assert.equal(nomRetenu(d, c.motDePasse), "current_password");
    assert.equal(c.mode, MODES.nouveauMotDePasse);
  });

  /*
   * `motDePasse` et `nouveauMotDePasse` ne désignent pas le même champ, et c'est
   * tout l'objet de ce second indice : le premier est ce qu'on remplit **depuis
   * le coffre** — l'actuel, sur un changement —, le second ce qu'on propose de
   * tirer au sort. Les confondre suggérait un mot de passe fort dans « Mot de
   * passe actuel » et laissait « Nouveau mot de passe » vide.
   */
  it("désigne séparément le champ où écrire un mot de passe neuf", () => {
    const d = formulaire(
      champ({ nom: "current_password", type: "password", autocomplete: "current-password" }),
      champ({ nom: "new_password", type: "password", autocomplete: "new-password" }),
      champ({ nom: "confirm_password", type: "password", autocomplete: "new-password" }),
    );
    const c = choisirCibles(d);
    assert.equal(nomRetenu(d, c.nouveauMotDePasse), "new_password");
    assert.notEqual(c.nouveauMotDePasse, c.motDePasse);
    assert.equal(nomRetenu(d, c.confirmation), "confirm_password");
  });

  it("les fait coïncider sur une inscription, où il n'y a qu'un mot de passe à écrire", () => {
    const d = formulaire(
      champ({ nom: "email", type: "email", autocomplete: "email" }),
      champ({ nom: "new_password", type: "password", autocomplete: "new-password" }),
      champ({ nom: "password_confirmation", type: "password", autocomplete: "new-password" }),
    );
    const c = choisirCibles(d);
    assert.equal(c.nouveauMotDePasse, c.motDePasse);
    assert.equal(nomRetenu(d, c.nouveauMotDePasse), "new_password");
  });

  it("retombe sur le seul champ disponible quand rien ne nomme le nouveau", () => {
    // `password` + `confirm_password` sans `autocomplete` : le premier est classé
    // « courant » faute de mieux, et c'est pourtant bien lui qu'une inscription
    // demande de choisir. Rien ne doit changer pour ce cas très courant.
    const d = formulaire(
      champ({ nom: "password", type: "password" }),
      champ({ nom: "confirm_password", type: "password" }),
    );
    const c = choisirCibles(d);
    assert.equal(c.mode, MODES.nouveauMotDePasse);
    assert.equal(nomRetenu(d, c.nouveauMotDePasse), "password");
    assert.equal(c.nouveauMotDePasse, c.motDePasse);
  });

  it("ne désigne aucun champ neuf hors d'un formulaire qui en demande un", () => {
    const d = formulaire(
      champ({ nom: "login", autocomplete: "username" }),
      champ({ nom: "password", type: "password", autocomplete: "current-password" }),
    );
    const c = choisirCibles(d);
    assert.equal(c.mode, MODES.connexion);
    assert.equal(c.nouveauMotDePasse, null);
  });

  it("désigne le champ de code à usage unique sans le confondre avec le mot de passe", () => {
    const d = formulaire(
      champ({ nom: "login", autocomplete: "username" }),
      champ({ nom: "password", type: "password", autocomplete: "current-password" }),
      champ({ nom: "otp", autocomplete: "one-time-code" }),
    );
    const c = choisirCibles(d);
    assert.equal(nomRetenu(d, c.codeUnique), "otp");
    assert.equal(nomRetenu(d, c.motDePasse), "password");
  });

  it("ne retient rien sur une page sans formulaire de connexion", () => {
    const d = formulaire(
      champ({ nom: "q", type: "search" }),
      champ({ nom: "newsletter_email", type: "email" }),
      champ({ nom: "cgu", type: "checkbox" }),
    );
    assert.equal(choisirCibles(d).mode, MODES.aucun);
  });

  it("ne prend pas un identifiant caché pour une cible", () => {
    const d = formulaire(
      champ({ nom: "username", type: "hidden", autocomplete: "username" }),
      champ({ nom: "password", type: "password", autocomplete: "current-password" }),
    );
    const c = choisirCibles(d);
    assert.equal(c.identifiant, null);
    assert.equal(c.mode, MODES.motDePasseSeul);
  });

  it("prend le champ voisin comme identifiant, mais seulement ancré par un mot de passe", () => {
    // Cas réel : Hacker News. `name=\"acct\"` est reconnu par son nom, mais le
    // dernier recours doit aussi fonctionner sur un champ sans aucun indice.
    const avecMotDePasse = formulaire(
      champ({ nom: "zz1" }),
      champ({ nom: "zz2", type: "password" }),
    );
    const c = choisirCibles(avecMotDePasse);
    assert.equal(c.mode, MODES.connexion);
    assert.equal(nomRetenu(avecMotDePasse, c.identifiant), "zz1");

    // Sans mot de passe pour l'ancrer, un champ anonyme n'est jamais un
    // identifiant : sinon toute page à formulaire deviendrait une connexion.
    assert.equal(choisirCibles(formulaire(champ({ nom: "zz1" }))).mode, MODES.aucun);
  });

  it("ne cherche le champ voisin ni après le mot de passe, ni dans un autre formulaire", () => {
    const apres = formulaire(
      champ({ nom: "pw", type: "password" }),
      champ({ nom: "zz" }),
    );
    assert.equal(choisirCibles(apres).identifiant, null);

    const ailleurs = formulaire(
      champ({ formulaire: "f:autre", nom: "zz" }),
      champ({ formulaire: "f:ici", nom: "pw", type: "password" }),
    );
    assert.equal(choisirCibles(ailleurs).identifiant, null);
  });

  it("ne prend pas un champ veto comme identifiant de voisinage", () => {
    const d = formulaire(
      champ({ nom: "recherche", type: "search" }),
      champ({ nom: "pw", type: "password" }),
    );
    assert.equal(choisirCibles(d).identifiant, null);
  });

  it("ne lève pas sur une entrée absurde", () => {
    for (const valeur of [undefined, null, "x", 5, [], [null]]) {
      assert.doesNotThrow(() => choisirCibles(valeur), String(valeur));
    }
    assert.equal(choisirCibles([{}]).mode, MODES.aucun);
  });
});

describe("formulaires de connexion réels", () => {
  const reels = formulairesReels();

  it("couvre au moins six pages de connexion distinctes", () => {
    assert.ok(Object.keys(reels).length >= 6, Object.keys(reels).join(", "));
  });

  for (const [nom, cas] of Object.entries(reels)) {
    it(`${nom} — ${cas.url}`, () => {
      const c = choisirCibles(cas.descripteurs);
      assert.equal(c.mode, cas.mode, `mode attendu ${cas.mode}`);
      assert.equal(nomRetenu(cas.descripteurs, c.identifiant), cas.nomIdentifiant, "identifiant");
      assert.equal(nomRetenu(cas.descripteurs, c.motDePasse), cas.nomMotDePasse, "mot de passe");
    });
  }

  it("ne retient jamais un champ invisible ou inerte sur ces pages", () => {
    for (const [nom, cas] of Object.entries(reels)) {
      const c = choisirCibles(cas.descripteurs);
      for (const indice of [c.identifiant, c.motDePasse, c.confirmation, c.codeUnique]) {
        if (indice === null) continue;
        const d = cas.descripteurs[indice];
        assert.equal(d.visible, true, `${nom} : champ invisible retenu (${d.nom})`);
        assert.equal(d.interactif, true, `${nom} : champ non interactif retenu (${d.nom})`);
        assert.notEqual(d.type, "hidden", `${nom} : champ caché retenu (${d.nom})`);
      }
    }
  });
});
