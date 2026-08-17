/*
 * Script de contenu. Script **classique**, chargé après `modele-champs.js` dans
 * le même monde isolé.
 *
 * Ce qu'il fait au chargement de la page : il pose des écouteurs. Rien d'autre.
 * Aucun balayage, aucun calcul d'origine, aucun message spontané, et **jamais**
 * de remplissage — celui-ci n'a lieu que sur un message du service worker,
 * lui-même déclenché par un clic dans la fenêtre de l'extension
 * (docs/design.md §6.3).
 *
 * Trois règles gouvernent ce fichier :
 *
 *  1. **Un mot de passe reçu pour remplissage ne survit pas à l'appel.** Il est
 *     posé dans le champ et la référence disparaît avec la portée de la
 *     fonction. Aucune variable de module ne le retient, rien ne le journalise.
 *     Il n'arrive d'ailleurs jamais dans un message adressé à la page : ce cadre
 *     le **réclame** au service worker, et le reçoit comme réponse à sa propre
 *     demande — donc lui seul, Chrome ne routant une réponse que vers
 *     l'expéditeur. Un cadre qui n'a pas réclamé ne voit rien passer.
 *  2. **Aucun secret dans une console, un message d'erreur ou une exception.**
 *     Les échecs sont des codes, jamais des valeurs.
 *  3. **L'origine ne vient jamais de la page.** Le seul calcul d'origine fait
 *     ici est `location.origin`, que le navigateur fournit et que la page ne
 *     peut pas modifier — contrairement à `document.domain`, qui n'est lu nulle
 *     part dans ce fichier.
 *
 * La valeur saisie par l'utilisateur, en revanche, est bien retenue
 * transitoirement : c'est ce qu'exige la proposition d'enregistrement
 * (docs/design.md §6.5), et c'est un chemin distinct du précédent. La différence
 * est nette et vaut d'être dite : un mot de passe **rempli** vient du coffre et
 * n'a aucune raison d'être gardé ; un mot de passe **saisi** n'est pas encore
 * dans le coffre, et l'oublier avant que l'utilisateur ait pu répondre à
 * l'invite reviendrait à ne pas offrir la fonction. Le tampon est vidé dès la
 * réponse, au départ de la page, et au bout de deux minutes sans soumission.
 */

(function () {
  "use strict";

  const modele = globalThis.SidVaultModeleChamps;
  if (!modele) return;

  /** Durée de vie maximale du tampon de saisie, en millisecondes. */
  const VIE_DU_TAMPON = 120_000;

  /*
   * Vocabulaire partagé avec `../commun/protocole.js`.
   *
   * Recopié, faute de pouvoir être importé : un script de contenu ne peut pas
   * être un module ES, et ce fichier n'a donc pas d'`import`. La recopie est
   * tenue par un test — `tests/vers-la-page.test.js` compare ces littéraux à
   * `SUJETS_DE_CADRE`, `SUJET_RECLAMATION` et `GENRES`, et échoue si l'un des deux
   * côtés dérive.
   */
  const SUJET_AUTORISER = "autoriserRemplissage";
  const SUJET_RECLAMATION = "reclamerSecret";
  const GENRE_IDENTIFIANT = "identifiant";
  const GENRE_CODE_UNIQUE = "code-unique";

  /** Délai après lequel on vérifie si un formulaire a disparu (soumission molle). */
  const DELAI_SOUMISSION_MOLLE = 700;

  /* ------------------------------------------------------------------ *
   * État local. Aucun secret venant du coffre n'y entre jamais.
   * ------------------------------------------------------------------ */

  /**
   * Dernières valeurs **saisies** par l'utilisateur, en attente d'une éventuelle
   * proposition d'enregistrement. Voir l'en-tête pour la raison de son existence.
   */
  let tampon = null;
  let minuteurTampon = null;

  /**
   * Trace du dernier remplissage : l'identifiant de l'entrée et un drapeau
   * disant si l'utilisateur a touché quoi que ce soit depuis. **Pas de mot de
   * passe** : c'est ce drapeau, et jamais une comparaison de valeurs, qui évite
   * de proposer d'enregistrer ce qui vient de sortir du coffre.
   */
  let dernierRemplissage = null;

  /**
   * Vrai pendant qu'un remplissage pose des valeurs.
   *
   * **Sans ce drapeau, le remplissage se piégeait lui-même.** Poser une valeur
   * émet un événement `input` bouillonnant — il le faut, sans quoi un formulaire
   * géré par un cadriciel garde son ancienne valeur. Mais l'écouteur de saisie
   * de ce fichier voit passer cet événement, relit les champs, et rangeait donc
   * dans le tampon un mot de passe qui venait du coffre. C'est exactement ce que
   * l'en-tête interdit : un mot de passe rempli ne survit pas à l'appel.
   */
  let poseEnCours = false;

  /** L'invite d'enregistrement affichée, s'il y en a une. */
  let invite = null;

  /* ------------------------------------------------------------------ *
   * Garde d'origine
   * ------------------------------------------------------------------ */

  /**
   * Ce cadre a-t-il le droit d'agir pour l'origine annoncée ?
   *
   * `origineAttendue` est calculée par le service worker depuis l'URL de
   * l'onglet, c'est-à-dire depuis le document de premier niveau. Un cadre
   * d'origine tierce a une `location.origin` différente et échoue donc ici :
   * c'est ainsi qu'est appliquée l'interdiction de remplir dans une iframe
   * tierce (docs/design.md §6.2 point 4). La comparaison porte sur
   * `location.origin`, valeur fournie par le navigateur — jamais sur
   * `document.domain`, qu'une page peut relâcher précisément pour se faire
   * passer pour un voisin.
   */
  function cadreAutorise(origineAttendue) {
    return typeof origineAttendue === "string" && origineAttendue === location.origin;
  }

  /** Ce cadre partage-t-il l'origine du document de premier niveau ? */
  function memeOrigineQueLeSommet() {
    if (window === window.top) return true;
    try {
      // Un accès qui réussit est déjà la preuve : le navigateur le refuse entre
      // origines différentes. La comparaison qui suit couvre le cas d'une page
      // ayant relâché `document.domain`, que `location.origin` ignore.
      return window.top.location.origin === location.origin;
    } catch {
      return false;
    }
  }

  /* ------------------------------------------------------------------ *
   * Relevé et remplissage
   * ------------------------------------------------------------------ */

  function relever() {
    const { descripteurs, elements } = modele.collecter(document);
    const cibles = modele.choisirCibles(descripteurs);
    return { descripteurs, elements, cibles };
  }

  /**
   * Pose une valeur dans un champ et le fait savoir à la page.
   *
   * L'affectation passe par le mutateur natif de `HTMLInputElement.prototype`,
   * puis deux événements bouillonnants sont émis. Sans eux, un formulaire géré
   * par un cadriciel garde son ancienne valeur dans son propre état et envoie un
   * champ vide malgré ce qui s'affiche.
   */
  function poser(champ, valeur) {
    const mutateur = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
    if (mutateur) mutateur.call(champ, valeur);
    else champ.value = valeur;
    champ.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
    champ.dispatchEvent(new Event("change", { bubbles: true, composed: true }));
  }

  /**
   * Remplit les champs.
   *
   * `motDePasse` n'est pas copié ailleurs, n'est pas journalisé, et disparaît
   * avec cette fonction. C'est aussi pour cela que l'appelant reçoit un compte
   * rendu de ce qui a été rempli, et jamais ce qui a été écrit.
   */
  function remplir(charge) {
    const { elements, cibles } = relever();

    if (cibles.mode === modele.MODES.aucun) {
      return { ok: false, code: "aucun-champ" };
    }

    const rempli = { identifiant: false, motDePasse: false, confirmation: false };

    poseEnCours = true;
    try {
      if (cibles.identifiant !== null && typeof charge.identifiant === "string" && charge.identifiant.length > 0) {
        poser(elements[cibles.identifiant], charge.identifiant);
        rempli.identifiant = true;
      }

      if (cibles.motDePasse !== null && typeof charge.motDePasse === "string" && charge.motDePasse.length > 0) {
        poser(elements[cibles.motDePasse], charge.motDePasse);
        rempli.motDePasse = true;
        if (cibles.confirmation !== null) {
          poser(elements[cibles.confirmation], charge.motDePasse);
          rempli.confirmation = true;
        }
      }
    } finally {
      poseEnCours = false;
    }

    // Ce que les champs contiennent désormais vient du coffre : le tampon de
    // saisie n'a plus rien à y voir, et le vider est la seule façon de garantir
    // qu'il ne porte pas un mot de passe rempli.
    oublierLeTampon();

    if (!rempli.identifiant && !rempli.motDePasse) {
      return { ok: false, code: "aucun-champ" };
    }

    // Le champ à remplir ensuite reçoit le curseur : sur une connexion en deux
    // étapes, c'est le bouton « Suivant » qui attend, pas un mot de passe.
    const aFocaliser = rempli.motDePasse ? cibles.motDePasse : cibles.identifiant;
    try {
      elements[aFocaliser].focus({ preventScroll: false });
    } catch {
      /* un champ peut refuser le focus ; sans conséquence */
    }

    dernierRemplissage = { id: charge.id ?? null, intact: true };
    fermerInvite();

    return { ok: true, mode: cibles.mode, rempli, aCodeUnique: cibles.codeUnique !== null };
  }

  /**
   * Ce cadre a-t-il de quoi recevoir ce genre de secret ?
   *
   * Vérifié **avant** de réclamer quoi que ce soit, et c'est ce qui fait qu'un
   * remplissage n'interroge le coffre que si la page a réellement une cible : un
   * cadre sans champ ne réclame rien, donc l'agent n'est pas dérangé, donc aucun
   * secret ne quitte le coffre pour rien.
   */
  function capablePour(genre) {
    const { cibles } = relever();
    if (genre === GENRE_CODE_UNIQUE) return cibles.codeUnique !== null;
    return cibles.mode !== modele.MODES.aucun;
  }

  /**
   * Réclame le secret au service worker, le pose, et rend compte.
   *
   * `reponse` est la seule variable qui porte un secret dans tout ce fichier, et
   * elle vit le temps de cette fonction. Elle n'est ni copiée, ni stockée, ni
   * incluse dans le compte rendu : l'appelant apprend **ce qui a été rempli**,
   * jamais ce qui a été écrit.
   *
   * Un refus est rendu nu, sans motif. Le service worker sait pourquoi il a
   * refusé — c'est lui qui a refusé — et le lui faire répéter par la page
   * n'ajouterait rien, tandis qu'un cadre qui annonce un motif à l'onglet
   * pourrait devancer le cadre qui, lui, a rempli.
   */
  async function reclamerPuisRemplir(message, repondre) {
    let reponse;
    try {
      reponse = await chrome.runtime.sendMessage({
        sujet: SUJET_RECLAMATION,
        jeton: message.jeton,
        id: message.idEntree,
        genre: message.genre,
      });
    } catch {
      repondre({ ok: false });
      return;
    }

    if (!reponse?.ok) {
      repondre({ ok: false });
      return;
    }

    const resultat =
      message.genre === GENRE_CODE_UNIQUE
        ? remplirCode(String(reponse.code ?? ""))
        : remplir({
            id: message.idEntree,
            identifiant: reponse.identifiant,
            motDePasse: reponse.motDePasse,
          });

    repondre(resultat.ok ? resultat : { ok: false });
  }

  /** Remplit le champ de code à usage unique, s'il y en a un. */
  function remplirCode(code) {
    const { elements, cibles } = relever();
    if (cibles.codeUnique === null) return { ok: false, code: "aucun-champ" };
    poseEnCours = true;
    try {
      poser(elements[cibles.codeUnique], code);
    } finally {
      poseEnCours = false;
    }
    try {
      elements[cibles.codeUnique].focus({ preventScroll: false });
    } catch {
      /* sans conséquence */
    }
    return { ok: true };
  }

  /* ------------------------------------------------------------------ *
   * Observation des saisies
   * ------------------------------------------------------------------ */

  function oublierLeTampon() {
    tampon = null;
    if (minuteurTampon !== null) {
      clearTimeout(minuteurTampon);
      minuteurTampon = null;
    }
  }

  function armerOubli() {
    if (minuteurTampon !== null) clearTimeout(minuteurTampon);
    minuteurTampon = setTimeout(oublierLeTampon, VIE_DU_TAMPON);
  }

  /**
   * Relit les champs pertinents et met le tampon à jour.
   *
   * Appelée sur saisie, jamais sur un minuteur : rien ne lit les champs d'une
   * page que l'utilisateur ne remplit pas.
   */
  function noterLaSaisie() {
    const { elements, cibles } = relever();
    if (cibles.motDePasse === null) return;

    const motDePasse = elements[cibles.motDePasse].value || "";
    if (motDePasse.length === 0) {
      oublierLeTampon();
      return;
    }

    const identifiant =
      cibles.identifiant !== null ? elements[cibles.identifiant].value || "" : "";

    tampon = { identifiant, motDePasse, mode: cibles.mode };
    armerOubli();
  }

  document.addEventListener(
    "input",
    (evenement) => {
      const cible = evenement.target;
      if (!cible || cible.tagName !== "INPUT") return;
      const type = (cible.type || "").toLowerCase();
      if (type !== "password" && type !== "text" && type !== "email" && type !== "tel") return;

      if (dernierRemplissage !== null) dernierRemplissage.intact = false;
      noterLaSaisie();
    },
    true,
  );

  /* ------------------------------------------------------------------ *
   * Détection de soumission
   * ------------------------------------------------------------------ */

  document.addEventListener(
    "submit",
    () => {
      // Les champs existent encore pendant l'événement : on les relit plutôt que
      // de faire confiance au tampon, qui peut avoir manqué un remplissage fait
      // par le navigateur lui-même.
      noterLaSaisie();
      const observation = tampon;
      setTimeout(() => envisagerUneProposition(observation), 0);
    },
    true,
  );

  /*
   * Soumission « molle » des applications monopage (docs/design.md §6.5). Après
   * un Entrée dans un champ ou un clic sur un bouton, on regarde si le champ de
   * mot de passe a disparu ou s'est masqué. C'est une heuristique, et elle est
   * assumée comme telle : sans balise `<form>` et sans navigation, il n'existe
   * aucun signal fiable.
   */
  function guetterUneSoumissionMolle() {
    if (tampon === null) return;
    const observation = tampon;
    setTimeout(() => {
      const { cibles } = relever();
      if (cibles.motDePasse === null) envisagerUneProposition(observation);
    }, DELAI_SOUMISSION_MOLLE);
  }

  document.addEventListener(
    "keydown",
    (evenement) => {
      if (evenement.key !== "Enter") return;
      const type = (evenement.target?.type || "").toLowerCase();
      if (type !== "password" && type !== "text" && type !== "email" && type !== "tel") return;
      guetterUneSoumissionMolle();
    },
    true,
  );

  document.addEventListener(
    "click",
    (evenement) => {
      const cible = evenement.target;
      if (!cible || typeof cible.closest !== "function") return;
      if (!cible.closest("button, input[type=submit], [role=button]")) return;
      guetterUneSoumissionMolle();
    },
    true,
  );

  window.addEventListener("pagehide", oublierLeTampon);

  /* ------------------------------------------------------------------ *
   * Proposition d'enregistrement
   * ------------------------------------------------------------------ */

  async function envisagerUneProposition(observation) {
    if (observation === null || observation === undefined) return;
    if (!memeOrigineQueLeSommet()) return;

    // Le service worker tranche création, mise à jour ou silence : il est le
    // seul à connaître les entrées de cette origine. Le script de contenu ne
    // fait que rapporter.
    let verdict;
    try {
      verdict = await chrome.runtime.sendMessage({
        sujet: "evaluerSoumission",
        identifiant: observation.identifiant,
        motDePasseNonVide: observation.motDePasse.trim().length > 0,
        remplissageIntact: dernierRemplissage?.intact === true,
      });
    } catch {
      // Le service worker n'a pas répondu : pas d'invite. Une invite qui ne peut
      // rien enregistrer est pire qu'aucune invite.
      return;
    }

    if (!verdict?.proposer) return;
    afficherInvite(verdict, observation);
  }

  /* ------------------------------------------------------------------ *
   * L'invite, dans une racine fantôme fermée
   *
   * Racine fermée pour deux raisons : la page ne peut pas restyler l'invite pour
   * la faire ressembler à autre chose, et les styles de l'invite ne peuvent pas
   * déborder sur la page. Tout est posé par la propriété `style` des éléments
   * (CSSOM), jamais par un attribut `style` ni par une balise `<style>` : la
   * politique de sécurité de contenu de la page ne peut donc pas la faire
   * disparaître.
   * ------------------------------------------------------------------ */

  function styler(element, styles) {
    for (const [propriete, valeur] of Object.entries(styles)) {
      element.style.setProperty(propriete, valeur);
    }
  }

  function fermerInvite() {
    if (invite === null) return;
    invite.hote.remove();
    invite = null;
  }

  const SOMBRE = () => window.matchMedia?.("(prefers-color-scheme: dark)").matches === true;

  function palette() {
    return SOMBRE()
      ? {
          fond: "#1e1e22",
          trait: "#43434e",
          texte: "#ececef",
          doux: "#a8a8b4",
          accent: "#d7b273",
          accentTexte: "#1e1e22",
          creux: "#26262b",
        }
      : {
          fond: "#ffffff",
          trait: "#c3c3cb",
          texte: "#1c1c20",
          doux: "#5c5c68",
          accent: "#8a6a33",
          accentTexte: "#ffffff",
          creux: "#ececed",
        };
  }

  function bouton(texte, couleurs, principal) {
    const b = document.createElement("button");
    b.type = "button";
    b.textContent = texte;
    styler(b, {
      font: "inherit",
      "font-size": "13px",
      "font-weight": principal ? "600" : "400",
      cursor: "pointer",
      "border-radius": "7px",
      border: `1px solid ${principal ? couleurs.accent : couleurs.trait}`,
      background: principal ? couleurs.accent : "transparent",
      color: principal ? couleurs.accentTexte : couleurs.doux,
      padding: "6px 13px",
    });
    return b;
  }

  function afficherInvite(verdict, observation) {
    fermerInvite();
    const c = palette();

    const hote = document.createElement("div");
    hote.setAttribute("aria-hidden", "false");
    styler(hote, { all: "initial", position: "static" });
    const racine = hote.attachShadow({ mode: "closed" });

    const boite = document.createElement("div");
    styler(boite, {
      position: "fixed",
      top: "16px",
      right: "16px",
      "z-index": "2147483647",
      width: "330px",
      "max-width": "calc(100vw - 32px)",
      background: c.fond,
      color: c.texte,
      border: `1px solid ${c.trait}`,
      "border-radius": "14px",
      "box-shadow": "0 1px 2px rgba(0,0,0,.2), 0 10px 30px rgba(0,0,0,.25)",
      padding: "14px 16px",
      font: '14px/1.5 "Segoe UI Variable Text", "Segoe UI", system-ui, sans-serif',
      "text-align": "left",
      "box-sizing": "border-box",
    });

    // Une entrée existante n'est pas modifiée depuis le navigateur, et l'invite
    // ne fait donc pas semblant d'offrir un bouton pour cela : voir la longue
    // explication de `enregistrer` dans `../arriere-plan/service.js`. Elle
    // informe, et referme.
    const informative = verdict.action === "mise-a-jour";

    const titre = document.createElement("div");
    titre.textContent = informative ? "Entrée déjà connue" : "Enregistrer dans SidVault ?";
    styler(titre, { "font-weight": "600", "font-size": "15px", "margin-bottom": "6px" });

    const detail = document.createElement("div");
    detail.textContent = texteDeLInvite(verdict, observation);
    styler(detail, { color: c.doux, "font-size": "13px", "margin-bottom": "12px" });

    const ligneNom = document.createElement("label");
    ligneNom.textContent = "Identifiant";
    styler(ligneNom, {
      display: "block",
      color: c.doux,
      "font-size": "12px",
      "margin-bottom": "4px",
    });

    const champNom = document.createElement("input");
    champNom.type = "text";
    champNom.value = observation.identifiant || "";
    champNom.placeholder = "nom d'utilisateur";
    styler(champNom, {
      font: "inherit",
      "font-size": "13px",
      width: "100%",
      "box-sizing": "border-box",
      color: c.texte,
      background: c.creux,
      border: `1px solid ${c.trait}`,
      "border-radius": "7px",
      padding: "6px 9px",
      "margin-bottom": "12px",
    });

    const actions = document.createElement("div");
    styler(actions, { display: "flex", gap: "8px" });

    const etat = document.createElement("div");
    styler(etat, { color: c.doux, "font-size": "12.5px", "margin-top": "10px" });
    etat.hidden = true;

    const valider = bouton("Enregistrer", c, true);
    const refuser = bouton(informative ? "Fermer" : "Pas maintenant", c, false);

    // Rien n'est enregistré sans ce clic. Le bouton est le seul chemin vers un
    // message d'écriture, et il n'y en a pas d'autre dans ce fichier.
    valider.addEventListener("click", async () => {
      valider.disabled = true;
      refuser.disabled = true;
      etat.hidden = false;
      etat.textContent = "Enregistrement…";
      let reponse;
      try {
        reponse = await chrome.runtime.sendMessage({
          sujet: "enregistrer",
          action: verdict.action,
          idExistant: verdict.idExistant ?? null,
          identifiant: champNom.value,
          motDePasse: observation.motDePasse,
        });
      } catch {
        reponse = { ok: false, texte: "Le service de l'extension n'a pas répondu." };
      }
      oublierLeTampon();
      if (reponse?.ok) {
        etat.textContent = "Enregistré.";
        setTimeout(fermerInvite, 1400);
      } else {
        etat.textContent = reponse?.texte || "Échec de l'enregistrement.";
        refuser.disabled = false;
        refuser.textContent = "Fermer";
      }
    });

    refuser.addEventListener("click", () => {
      oublierLeTampon();
      fermerInvite();
    });

    /*
     * Ce qui n'a pas lieu d'être là n'est pas caché : il n'est pas construit.
     *
     * L'attribut `hidden` aurait suffi pour les boutons, mais pas pour
     * l'étiquette : `[hidden] { display: none }` vient de la feuille du moteur de
     * rendu, et **n'importe quelle** déclaration `display` d'auteur la bat. Ce
     * fichier posant `display: block` sur l'étiquette par le CSSOM, elle restait
     * affichée au-dessus d'une invite qui ne demande plus rien — ce qui s'est vu
     * à l'écran lors du pilotage. La feuille de la fenêtre de bureau porte la
     * même mise en garde ; ne pas ajouter le nœud est plus simple que de lutter
     * contre la cascade.
     */
    actions.append(...(informative ? [refuser] : [valider, refuser]));
    boite.append(titre, detail);
    if (!informative) boite.append(ligneNom, champNom);
    boite.append(actions, etat);
    racine.append(boite);
    (document.body || document.documentElement).append(hote);
    invite = { hote };
  }

  function texteDeLInvite(verdict, observation) {
    const origine = location.origin;
    if (verdict.action === "mise-a-jour") {
      return (
        `Une entrée existe déjà pour ${origine} avec cet identifiant. SidVault ne la ` +
        "modifie pas depuis le navigateur : l'extension n'a pas le droit de lire la note " +
        "ni la graine TOTP de l'entrée, et les réécrire à vide les détruirait. Changez ce " +
        "mot de passe dans la fenêtre SidVault."
      );
    }
    if (observation.identifiant.trim().length === 0) {
      return `Aucun identifiant n'a été saisi sur cette page. Complétez-le avant d'enregistrer pour ${origine}.`;
    }
    return `Nouvelle entrée pour ${origine}.`;
  }

  /* ------------------------------------------------------------------ *
   * Messages venant du service worker
   * ------------------------------------------------------------------ */

  /*
   * **Le silence est ici un choix de protocole, pas un oubli.**
   *
   * Un message envoyé à un onglet sans préciser de cadre parvient à **tous** ses
   * cadres, et le navigateur ne délivre que la première réponse reçue. Un cadre
   * qui répondrait « je n'ai rien » ou « je refuse » gagnerait donc la course
   * contre le cadre qui, lui, a de quoi faire. C'est exactement ce qui est
   * arrivé en pilotant l'extension : un formulaire logé dans une iframe de même
   * origine était bel et bien rempli, tandis que le service worker rapportait
   * un échec, parce que le cadre principal — sans champ — avait répondu le
   * premier.
   *
   * Donc : un cadre ne répond que s'il a quelque chose à faire, et se tait
   * sinon. Le service worker interroge d'abord le cadre principal, puis, si
   * celui-ci se tait, tous les cadres — et le seul qui réponde est alors un
   * cadre capable et autorisé.
   *
   * Le sujet `diagnostic` est le pendant de cette règle : il fait parler
   * précisément les cadres qui se taisent pour cause d'origine tierce, et
   * uniquement ceux qui portent réellement un formulaire, afin que
   * l'utilisateur apprenne quelle origine réclame ses identifiants
   * (docs/design.md §6.2 point 4) sans qu'un cadre publicitaire quelconque
   * fasse dire à l'extension qu'un formulaire est ailleurs.
   *
   * **Aucun de ces messages ne porte de secret, et c'est ce qui rend la diffusion
   * acceptable.** Un cadre tiers reçoit bien l'autorisation, la refuse ici, et
   * n'obtiendra rien s'il la présente quand même : le service worker revérifie
   * son origine contre celle que le navigateur lui attribue. La garde
   * `cadreAutorise` ci-dessous n'en devient pas redondante — une demande qui
   * n'aurait jamais dû être émise est un défaut même quand elle est refusée
   * (docs/extension.md §6).
   */
  chrome.runtime.onMessage.addListener((message, _expediteur, repondre) => {
    if (!message || typeof message.sujet !== "string") return undefined;

    if (message.sujet === "diagnostic") {
      if (cadreAutorise(message.origineAttendue)) return undefined;
      const { cibles } = relever();
      if (cibles.mode === modele.MODES.aucun) return undefined;
      repondre({ ok: false, code: "cadre-tiers", origineReelle: location.origin });
      return true;
    }

    if (message.sujet !== "sonder" && message.sujet !== SUJET_AUTORISER) {
      return undefined;
    }
    if (!cadreAutorise(message.origineAttendue)) return undefined;

    switch (message.sujet) {
      case "sonder": {
        const { cibles } = relever();
        if (cibles.mode === modele.MODES.aucun) return undefined;
        repondre({
          ok: true,
          mode: cibles.mode,
          aIdentifiant: cibles.identifiant !== null,
          aMotDePasse: cibles.motDePasse !== null,
          aCodeUnique: cibles.codeUnique !== null,
          sommet: window === window.top,
          // Origine de **ce cadre**, telle que le navigateur la rend. Elle sert à
          // la fenêtre de l'extension, qui affiche ce que la page offre ; elle
          // **ne sert plus** à composer `FillArgs`. Le service worker prend
          // désormais les deux origines de `FillArgs` du navigateur — l'URL de
          // l'onglet pour `top_origin`, l'expéditeur du message pour `origin` —
          // ce qui retire du chemin du secret la seule valeur qu'un cadre y
          // déclarait.
          origine: location.origin,
        });
        return true;
      }

      case SUJET_AUTORISER: {
        const genre = message.genre === GENRE_CODE_UNIQUE ? GENRE_CODE_UNIQUE : GENRE_IDENTIFIANT;
        // Rien n'est réclamé par un cadre qui n'a pas de quoi remplir : il se
        // tait, et un autre cadre du même onglet pourra répondre.
        if (!capablePour(genre)) return undefined;
        // La réponse viendra de `reclamerPuisRemplir`, après l'aller-retour par
        // lequel le secret arrive. D'où le `true` : le canal reste ouvert.
        reclamerPuisRemplir({ ...message, genre }, repondre);
        return true;
      }

      default:
        return undefined;
    }
  });
})();
