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
 * La valeur **saisie** par l'utilisateur suit un chemin distinct, et ce fichier
 * ne la retient pas non plus. La différence vaut d'être dite : un mot de passe
 * rempli vient du coffre et n'a aucune raison d'être gardé ; un mot de passe saisi
 * n'est pas encore dans le coffre, et l'oublier avant que son propriétaire ait pu
 * répondre à l'invite reviendrait à ne pas offrir la fonction (docs/design.md
 * §6.5). Il est donc gardé — mais **ailleurs**.
 *
 * **Pourquoi ailleurs, et c'est la correction d'un défaut qui rendait la fonction
 * inutilisable.** Ce fichier relevait les champs pendant l'événement `submit`,
 * ce qui marchait, puis remettait l'invite à un tour de boucle plus tard. Sur une
 * connexion ordinaire, la page a déjà navigué à cet instant : ce script est
 * détruit, et l'invite meurt avec lui. Le propriétaire du coffre n'avait donc
 * jamais l'occasion d'enregistrer quoi que ce soit. Cela ne se répare pas en
 * allant plus vite — une navigation ne se bloque pas de façon fiable, et tenter de
 * la bloquer serait pire que le défaut. Ce qui doit survivre à la page, c'est
 * l'observation : elle est confiée au service worker **dans la portée de
 * l'événement**, jamais depuis un minuteur, et c'est lui qui ramène l'invite sur
 * la page suivante (`../arriere-plan/propositions.js`).
 *
 * Ce fichier ne garde donc, entre deux événements, **aucune valeur de champ** : il
 * relit les champs au moment où il en a besoin — la soumission — et transmet.
 * L'invite qu'il affiche ensuite ne porte pas le mot de passe : elle nomme une
 * origine, propose un nom d'utilisateur, et le clic fait écrire le service worker
 * depuis sa propre copie. Un mot de passe saisi ne repasse donc jamais par une
 * page, pas même par celle qui l'a saisi.
 */

(function () {
  "use strict";

  const modele = globalThis.SidVaultModeleChamps;
  if (!modele) return;

  /*
   * Vocabulaire partagé avec `../commun/protocole.js`.
   *
   * Recopié, faute de pouvoir être importé : un script de contenu ne peut pas
   * être un module ES, et ce fichier n'a donc pas d'`import`. La recopie est
   * tenue par un test — `tests/vers-la-page.test.js` compare ces littéraux à
   * `SUJETS_DE_CADRE`, `SUJET_RECLAMATION`, `SUJETS_DE_PROPOSITION` et `GENRES`, et
   * échoue si l'un des deux côtés dérive.
   */
  const SUJET_AUTORISER = "autoriserRemplissage";
  const SUJET_RECLAMATION = "reclamerSecret";
  const SUJET_PROPOSITION = "propositionEnAttente";
  const SUJET_CAPTURER = "capturerSaisie";
  const SUJET_CONFIRMER = "confirmerSaisie";
  const SUJET_RETIRER = "retirerSaisie";
  const SUJET_RECLAMER_PROPOSITION = "reclamerProposition";
  const SUJET_ENREGISTRER = "enregistrerProposition";
  const SUJET_ABANDONNER = "abandonnerProposition";
  const GENRE_IDENTIFIANT = "identifiant";
  const GENRE_CODE_UNIQUE = "code-unique";
  const SUJET_CANDIDATS_RAPIDE = "candidatsRemplissageRapide";
  const SUJET_DEVERROUILLER_RAPIDE = "deverrouillerDepuisPage";
  const SUJET_REMPLIR_RAPIDE = "remplirDepuisPage";
  const ETAT_DEVERROUILLE = "Unlocked";

  /** Délai après lequel on vérifie si un formulaire a disparu (soumission molle). */
  const DELAI_SOUMISSION_MOLLE = 700;

  /* ------------------------------------------------------------------ *
   * État local. **Aucun mot de passe n'y entre jamais**, ni celui du coffre, ni
   * celui que l'utilisateur vient de taper.
   * ------------------------------------------------------------------ */

  /**
   * Trace du dernier remplissage : l'identifiant de l'entrée et un drapeau
   * disant si l'utilisateur a touché quoi que ce soit depuis. **Pas de mot de
   * passe** : c'est ce drapeau, et jamais une comparaison de valeurs, qui évite
   * de proposer d'enregistrer ce qui vient de sortir du coffre.
   */
  let dernierRemplissage = null;

  /**
   * Minuteur du contrôle de soumission molle, s'il court.
   *
   * Non nul veut dire : une saisie a été confiée au service worker à titre
   * **provisoire**, et ce fichier doit encore dire si la soumission a bien eu
   * lieu. Ne porte aucune valeur de champ.
   */
  let attenteMolle = null;

  /**
   * Vrai pendant qu'un remplissage pose des valeurs.
   *
   * Poser une valeur émet un événement `input` bouillonnant — il le faut, sans quoi
   * un formulaire géré par un cadriciel garde son ancienne valeur dans son propre
   * état et envoie un champ vide malgré ce qui s'affiche. Mais l'écouteur de saisie
   * de ce fichier voit passer cet événement et prendrait la pose pour une frappe de
   * l'utilisateur.
   *
   * **Ce drapeau existait déjà et n'était lu nulle part**, ce qui se voyait sur un
   * enchaînement précis : après un remplissage suivi d'un code à usage unique, les
   * événements du second effaçaient la trace « ce formulaire vient du coffre », et
   * la soumission proposait d'enregistrer le mot de passe que le coffre venait de
   * livrer. Il est maintenant lu.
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

  /**
   * Relit les champs pertinents et rend ce qui y est écrit.
   *
   * **Rien n'est mémorisé** : la valeur rendue vit dans la portée de l'appelant, et
   * l'appelant la confie aussitôt au service worker. Appelée sur soumission
   * seulement, jamais sur un minuteur : rien ne lit les champs d'une page que
   * l'utilisateur ne soumet pas.
   *
   * @returns {{identifiant: string, motDePasse: string} | null}
   */
  function lireLaSaisie() {
    const { elements, cibles } = relever();
    if (cibles.motDePasse === null) return null;

    const motDePasse = elements[cibles.motDePasse].value || "";
    if (motDePasse.length === 0) return null;

    const identifiant =
      cibles.identifiant !== null ? elements[cibles.identifiant].value || "" : "";

    return { identifiant, motDePasse };
  }

  /**
   * Envoie sans rien attendre en retour.
   *
   * Une soumission détruit la page : la promesse d'un `sendMessage` émis à cet
   * instant ne sera jamais tenue ni rejetée dans un contexte qui existe encore.
   * Ce qui compte est que l'appel ait **lieu**, et il a lieu ici, dans la portée de
   * l'événement. Le rejet est absorbé sans motif : il n'y a rien à rattraper, et
   * rien à écrire dans une console.
   */
  function envoyerSansSuite(message) {
    try {
      const promesse = chrome.runtime.sendMessage(message);
      if (promesse !== null && typeof promesse?.catch === "function") promesse.catch(() => {});
    } catch {
      /* le service worker n'est pas joignable ; il n'y a pas d'invite, et c'est tout */
    }
  }

  /**
   * Confie une saisie au service worker.
   *
   * **Appelée dans la portée de l'événement de soumission, jamais depuis un
   * minuteur.** C'est toute la correction du défaut : un tour de boucle plus tard,
   * ce script n'existe plus.
   *
   * `provisoire` marque une soumission molle présumée, dont on ne saura qu'après
   * un délai si elle en était une.
   *
   * @returns {boolean} vrai si quelque chose a été confié.
   */
  function confierLaSaisie(provisoire) {
    // Un cadre qui ne partage pas l'origine du document de premier niveau ne
    // provoque aucune invite (docs/extension.md §9). La garde est ici, avant
    // l'envoi : une demande qui n'aurait jamais dû être émise est un défaut même
    // quand elle est refusée.
    if (!memeOrigineQueLeSommet()) return false;

    const observation = lireLaSaisie();
    if (observation === null) return false;

    envoyerSansSuite({
      sujet: SUJET_CAPTURER,
      identifiant: observation.identifiant,
      motDePasse: observation.motDePasse,
      remplissageIntact: dernierRemplissage?.intact === true,
      provisoire: provisoire === true,
    });
    return true;
  }

  document.addEventListener(
    "input",
    (evenement) => {
      const cible = evenement.target;
      if (!cible || cible.tagName !== "INPUT") return;
      const type = (cible.type || "").toLowerCase();
      if (type !== "password" && type !== "text" && type !== "email" && type !== "tel") return;

      // Les événements qu'un remplissage émet lui-même ne sont pas une frappe de
      // l'utilisateur, et ne doivent donc pas effacer la trace « ce formulaire vient
      // du coffre ».
      if (poseEnCours) return;

      // Le seul état que la saisie modifie ici. Les valeurs, elles, sont relues au
      // moment de la soumission : les garder d'un événement à l'autre n'apporterait
      // rien et allongerait la durée pendant laquelle une page en porte.
      if (dernierRemplissage !== null) dernierRemplissage.intact = false;
    },
    true,
  );

  /* ------------------------------------------------------------------ *
   * Détection de soumission
   * ------------------------------------------------------------------ */

  document.addEventListener(
    "submit",
    () => {
      // Les champs existent encore pendant l'événement, et le service worker
      // survivra à la navigation qui suit. Les deux moitiés de la correction sont
      // dans cette seule ligne.
      confierLaSaisie(false);
    },
    true,
  );

  /*
   * Soumission « molle » des applications monopage (docs/design.md §6.5). Après
   * un Entrée dans un champ ou un clic sur un bouton, on regarde si le champ de
   * mot de passe a disparu ou s'est masqué. C'est une heuristique, et elle est
   * assumée comme telle : sans balise `<form>` et sans navigation, il n'existe
   * aucun signal fiable.
   *
   * **Elle souffrait du même défaut que la soumission dure, en plus discret.** Une
   * application monopage qui finit par vraiment naviguer — après son appel réseau,
   * par un `location.assign` — détruisait ce script avant les sept cents
   * millisecondes du contrôle, et l'invite disparaissait comme dans le cas dur. La
   * saisie est donc confiée **d'emblée**, dans la portée de l'événement, marquée
   * provisoire pour que le service worker ne présente encore rien ; le contrôle
   * différé se contente ensuite de trancher :
   *
   *  - le champ de mot de passe a disparu → c'était une soumission, on confirme ;
   *  - il est toujours là → ce n'en était pas une, on reprend la saisie.
   *
   * Et si la page s'en va avant le contrôle, `pagehide` confirme : un champ de mot
   * de passe qui disparaît avec son document tout entier est la forme la plus nette
   * du signal que ce contrôle cherche.
   */
  function guetterUneSoumissionMolle() {
    if (!confierLaSaisie(true)) return;
    if (attenteMolle !== null) clearTimeout(attenteMolle);
    attenteMolle = setTimeout(() => {
      attenteMolle = null;
      const { cibles } = relever();
      envoyerSansSuite({ sujet: cibles.motDePasse === null ? SUJET_CONFIRMER : SUJET_RETIRER });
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

  window.addEventListener("pagehide", () => {
    if (attenteMolle === null) return;
    clearTimeout(attenteMolle);
    attenteMolle = null;
    envoyerSansSuite({ sujet: SUJET_CONFIRMER });
  });

  /* ------------------------------------------------------------------ *
   * Suggestion d'un mot de passe fort
   *
   * Tiré **localement** (`generateur-mdp.js`), jamais demandé à l'agent : le
   * relais n'accepte qu'une liste fermée de messages et refuse explicitement
   * de renvoyer un mot de passe généré à l'extension
   * (`crates/sidvault-proxy/src/pont.rs`) — une frontière délibérée que ce
   * fichier ne cherche pas à contourner. Une fois posé dans le champ, ce mot
   * de passe suit le chemin ordinaire d'une saisie : `confierLaSaisie` le lit
   * à la soumission comme n'importe quelle valeur tapée à la main, et
   * l'invite d'enregistrement propose de le garder — c'est pour cela que
   * `remplirMotDePasseGenere`, ci-dessous, efface `dernierRemplissage`.
   * ------------------------------------------------------------------ */

  const generateur = globalThis.SidVaultGenerateurMotDePasse;

  /** Une seule bulle à la fois, refusée au plus une fois par chargement de page. */
  let suggestion = null;
  let suggestionRefusee = false;

  function fermerSuggestion() {
    if (suggestion === null) return;
    suggestion.hote.remove();
    suggestion = null;
  }

  /**
   * Pose un mot de passe généré dans le champ de **nouveau** mot de passe et sa
   * confirmation, s'il y en a une.
   *
   * `cibles.nouveauMotDePasse`, jamais `cibles.motDePasse` : sur un changement
   * de mot de passe, le second désigne le mot de passe **actuel** — celui qu'on
   * remplit depuis le coffre (`modele-champs.js`, `repartirMotsDePasse`) — et
   * écrire l'aléa là écrirait dans « actuel » et « confirmer » en laissant
   * « nouveau » vide. Sur une inscription les deux se confondent, et rien ne
   * change.
   *
   * **`dernierRemplissage` est effacé, et le contraire était un défaut.** La
   * proposition d'enregistrement naît de `dernierRemplissage.intact === false`,
   * et `intact` ne bascule que par l'écouteur `input`, qui sort tôt tant que
   * `poseEnCours` est vrai — c'est-à-dire pendant cette pose. Ne rien toucher
   * ici laissait donc la trace « ce formulaire vient du coffre » intacte après
   * un « remplir depuis le coffre » suivi d'un « générer et utiliser » : la
   * soumission concluait « rien à proposer », et le mot de passe généré était
   * perdu sans le moindre signal. Ce mot de passe-ci n'est enregistré nulle
   * part, et la soumission qui suit doit proposer de le faire.
   */
  function remplirMotDePasseGenere(motDePasse) {
    const { elements, cibles } = relever();
    if (cibles.nouveauMotDePasse === null) return false;
    poseEnCours = true;
    try {
      poser(elements[cibles.nouveauMotDePasse], motDePasse);
      if (cibles.confirmation !== null) poser(elements[cibles.confirmation], motDePasse);
    } finally {
      poseEnCours = false;
    }
    try {
      elements[cibles.nouveauMotDePasse].focus({ preventScroll: false });
    } catch {
      /* un champ peut refuser le focus ; sans conséquence */
    }
    dernierRemplissage = null;
    return true;
  }

  /**
   * Affiche la bulle de suggestion, dans la même racine fantôme fermée que
   * l'invite d'enregistrement, pour la même raison : ni la page ne peut la
   * restyler, ni ses styles ne peuvent en déborder. Tire une première valeur
   * dès l'affichage — l'afficher ne remplit rien, seul un clic sur
   * « Utiliser » le fait, donc rien n'est encore posé sans geste explicite.
   */
  function afficherSuggestion() {
    if (!generateur || suggestionRefusee || suggestion !== null) return;
    fermerInvite();
    const c = palette();

    const hote = document.createElement("div");
    styler(hote, { all: "initial", position: "static" });
    const racine = hote.attachShadow({ mode: "closed" });
    habiller(racine);

    const boite = document.createElement("div");
    boite.className = "sv-invite";
    styler(boite, {
      position: "fixed",
      top: "16px",
      right: "16px",
      "z-index": "2147483647",
      width: "310px",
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

    const titre = document.createElement("div");
    titre.className = "sv-invite-titre";
    titre.textContent = "Mot de passe fort suggéré";
    styler(titre, { "font-weight": "600", "font-size": "15px", "margin-bottom": "8px" });

    const zoneValeur = document.createElement("div");
    zoneValeur.className = "sv-invite-valeur";
    styler(zoneValeur, {
      background: c.creux,
      border: `1px solid ${c.trait}`,
      "border-radius": "7px",
      padding: "8px 10px",
      "margin-bottom": "12px",
      "word-break": "break-all",
      // Un mot de passe se relit caractère par caractère. Un chasse fixe et un
      // peu d'interlettrage rendent la différence entre `l`, `1` et `I`
      // lisible sans avoir à la deviner.
      "letter-spacing": "0.02em",
      font: `13px/1.5 ${POLICE_MONO}`,
    });

    const actions = document.createElement("div");
    // `wrap` plutôt qu'un débordement : trois boutons de largeur variable ne
    // tiennent pas toujours sur une invite de 310 px, et « Pas maintenant » se
    // brisait alors en deux lignes **à l'intérieur** du bouton. Le `nowrap` de
    // `bouton()` garde chaque libellé entier ; celui-ci laisse le dernier
    // bouton passer dessous quand il le faut, ce qui reste lisible.
    styler(actions, { display: "flex", "flex-wrap": "wrap", gap: "8px" });

    const boutonUtiliser = bouton("Utiliser", c, true);
    const boutonRegenerer = bouton("Régénérer", c, false);
    const boutonFermer = bouton("Pas maintenant", c, false);

    let valeurCourante = null;

    function tirer() {
      valeurCourante = generateur.generer({ longueur: generateur.LONGUEUR_DEFAUT });
      zoneValeur.textContent = valeurCourante ?? "Échec de la génération.";
    }

    boutonRegenerer.addEventListener("click", tirer);

    boutonUtiliser.addEventListener("click", () => {
      if (valeurCourante === null) return;
      remplirMotDePasseGenere(valeurCourante);
      fermerSuggestion();
    });

    boutonFermer.addEventListener("click", () => {
      suggestionRefusee = true;
      fermerSuggestion();
    });

    tirer();
    actions.append(boutonUtiliser, boutonRegenerer, boutonFermer);
    boite.append(titre, zoneValeur, actions);
    racine.append(boite);
    (document.body || document.documentElement).append(hote);
    suggestion = { hote };
  }

  /*
   * Se déclenche au focus du champ de **nouveau** mot de passe d'un formulaire
   * reconnu comme inscription ou changement de mot de passe
   * (`MODES.nouveauMotDePasse`), et seulement s'il est encore vide — un champ
   * déjà rempli, par l'utilisateur ou par cette bulle elle-même, ne relance
   * pas la suggestion : `cible.value !== ""` suffit à le voir, sans avoir
   * besoin d'un drapeau séparé pour ce cas précis.
   *
   * `cibles.nouveauMotDePasse` et non `cibles.motDePasse` : sur un changement
   * de mot de passe, ce dernier désigne le mot de passe **actuel**, et la
   * bulle n'apparaissait donc qu'en focalisant « Mot de passe actuel », jamais
   * « Nouveau mot de passe » — l'inverse de ce qu'elle sert à faire. Sans
   * champ de nouveau mot de passe identifié, rien n'est suggéré.
   */
  document.addEventListener(
    "focusin",
    (evenement) => {
      const cible = evenement.target;
      if (!cible || cible.tagName !== "INPUT") return;
      if ((cible.type || "").toLowerCase() !== "password") return;
      if (cible.value !== "") return;
      const { cibles, elements } = relever();
      if (cibles.mode !== modele.MODES.nouveauMotDePasse) return;
      if (cibles.nouveauMotDePasse === null) return;
      if (elements[cibles.nouveauMotDePasse] !== cible) return;
      afficherSuggestion();
    },
    true,
  );

  /* ------------------------------------------------------------------ *
   * Remplissage rapide : une icône ancrée au champ de connexion reconnu
   *
   * Évite d'ouvrir la fenêtre de l'extension pour l'action la plus
   * fréquente — remplir un identifiant déjà connu. Rendue dans une racine
   * fantôme fermée, comme la bulle de suggestion ci-dessus et pour la même
   * raison : la page ne peut ni la restyler ni la scripter, ce qui fait
   * qu'un clic dessus est un vrai geste de l'utilisateur, au même titre
   * qu'un clic dans le popup.
   *
   * **N'introduit aucun nouveau chemin vers un secret.** Le remplissage
   * lui-même passe par la chaîne d'autorisation qui existait déjà pour le
   * popup — diffusion à tous les cadres de l'onglet, réclamation par le seul
   * cadre capable et autorisé (`SUJET_AUTORISER`, `reclamerPuisRemplir`
   * ci-dessus). `SUJET_REMPLIR_RAPIDE` ne fait que déclencher cette même
   * chaîne depuis une source différente — voir
   * `service.js::remplirDepuisPage`, qui appelle la même
   * `autoriserPuisRemplir` que le popup, avec une origine prise du
   * navigateur, jamais du message.
   * ------------------------------------------------------------------ */

  const SVG_NS = "http://www.w3.org/2000/svg";

  /**
   * Petit cadenas, construit en DOM SVG plutôt qu'en `innerHTML` — même
   * règle que le reste de ce fichier : rien n'est posé par interprétation de
   * balisage, même une constante sans donnée de page.
   *
   * Ce n'est plus la marque affichée d'ordinaire, mais le **repli** de
   * `poserLaMarque` : voir cette fonction pour ce qui peut faire échouer le
   * logo, et pourquoi ce dessin-ci ne peut pas échouer.
   */
  function construireCadenas(couleur) {
    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("width", "62%");
    svg.setAttribute("height", "62%");
    svg.setAttribute("fill", "none");

    const anse = document.createElementNS(SVG_NS, "path");
    anse.setAttribute("d", "M8 10V7a4 4 0 0 1 8 0v3");
    anse.setAttribute("stroke", couleur);
    anse.setAttribute("stroke-width", "2");
    anse.setAttribute("stroke-linecap", "round");

    const corps = document.createElementNS(SVG_NS, "rect");
    corps.setAttribute("x", "5");
    corps.setAttribute("y", "10");
    corps.setAttribute("width", "14");
    corps.setAttribute("height", "10");
    corps.setAttribute("rx", "2.5");
    corps.setAttribute("fill", couleur);

    svg.append(anse, corps);
    return svg;
  }

  /**
   * Pose la marque dans le bouton de l'icône : le logo SidVault, ou le
   * cadenas dessiné s'il ne peut pas s'afficher.
   *
   * Le logo est une `data:` URI portée par `marque-sidvault.js` — voir ce
   * fichier pour la raison de ce choix plutôt que d'une ressource déclarée
   * dans `web_accessible_resources`, qui rendrait l'extension détectable par
   * n'importe quelle page.
   *
   * **Le repli n'est pas décoratif.** Une page dont la politique de sécurité
   * de contenu restreint `img-src` sans autoriser `data:` refusera l'image, et
   * l'icône se réduirait à un bouton vide — un geste offert qui ne se voit
   * pas. Le cadenas, lui, est construit en nœuds SVG : ce n'est pas une
   * ressource chargée, donc aucune politique de page ne peut l'empêcher
   * d'apparaître. L'échec se constate sur l'événement `error` de l'image,
   * seule chose que le navigateur nous en dise.
   *
   * L'habillage suit la marque : le cadenas est un pictogramme d'un seul
   * trait, qui a besoin d'un cadre pour se détacher du champ ; le logo porte
   * déjà son propre anneau sombre, et l'enfermer dans un second cadre ne
   * ferait que le rétrécir.
   */
  function poserLaMarque(bouton, c) {
    const cadre = () =>
      styler(bouton, {
        background: c.fond,
        border: `1px solid ${c.trait}`,
        "box-shadow": "0 1px 2px rgba(0,0,0,.18)",
      });

    const donnees = globalThis.SidVaultMarque?.PNG_48;
    if (typeof donnees !== "string" || donnees.length === 0) {
      cadre();
      bouton.append(construireCadenas(c.accent));
      return;
    }

    const image = document.createElement("img");
    // Décoratif : le bouton porte déjà son `aria-label`, et une seconde
    // annonce ferait lire deux fois la même chose.
    image.alt = "";
    styler(image, {
      display: "block",
      width: "100%",
      height: "100%",
      "object-fit": "contain",
      "pointer-events": "none",
    });
    image.addEventListener(
      "error",
      () => {
        image.remove();
        cadre();
        bouton.append(construireCadenas(c.accent));
      },
      { once: true },
    );
    bouton.append(image);
    // La source en dernier : l'écouteur doit être posé avant que le
    // chargement puisse échouer.
    image.src = donnees;
  }

  /** Une connexion à un compte existant — jamais une inscription. */
  function estModeDeConnexion(mode) {
    return (
      mode === modele.MODES.connexion ||
      mode === modele.MODES.deuxEtapes ||
      mode === modele.MODES.motDePasseSeul
    );
  }

  /** Le champ sur lequel ancrer l'icône, ou `null` si rien n'y a droit. */
  function trouverChampAncre() {
    // Un cadre d'origine tierce n'a pas d'icône, donc pas de clic à offrir :
    // docs/design.md §6.2 point 4 interdit d'y remplir, et poser l'icône serait
    // proposer un geste qui sera refusé — ou pire, en faire le déclencheur d'une
    // demande que le service worker ne devrait jamais recevoir (docs/extension.md
    // §6). La garde est ici plutôt que chez chaque appelant : c'est le seul point
    // par lequel l'icône naît.
    if (!memeOrigineQueLeSommet()) return null;
    const { elements, cibles } = relever();
    if (!estModeDeConnexion(cibles.mode)) return null;
    const indice = cibles.motDePasse !== null ? cibles.motDePasse : cibles.identifiant;
    return indice !== null ? elements[indice] : null;
  }

  /** État de l'icône et de son panneau, ou `null` si aucun n'existe. */
  let icone = null;

  function surClicExterieur(evenement) {
    if (icone === null) return;
    const chemin = evenement.composedPath();
    if (chemin.includes(icone.hote)) return;
    if (icone.panneauHote !== null && chemin.includes(icone.panneauHote)) return;
    fermerPanneau();
  }

  function surEchapPanneau(evenement) {
    if (evenement.key === "Escape") fermerPanneau();
  }

  function fermerPanneau() {
    if (icone === null || icone.panneauHote === null) return;
    icone.panneauHote.remove();
    icone.panneauHote = null;
    document.removeEventListener("mousedown", surClicExterieur, true);
    document.removeEventListener("keydown", surEchapPanneau, true);
  }

  function fermerIcone() {
    if (icone === null) return;
    fermerPanneau();
    icone.hote.remove();
    icone = null;
  }

  /** Écart entre l'icône et ce qu'elle longe : le bord du champ, ou un bouton du site. */
  const MARGE_ICONE = 6;

  /** L'élément de la page au premier plan en (x, y), nos propres hôtes exclus. */
  function premierPlan(x, y) {
    if (typeof document.elementsFromPoint !== "function") return null;
    for (const element of document.elementsFromPoint(x, y)) {
      if (element !== icone.hote && element !== icone.panneauHote) return element;
    }
    return null;
  }

  /** Vrai si `element` est le champ ou l'un de ses ancêtres, racines fantômes traversées. */
  function porteLeChamp(element) {
    for (let n = icone.champCible; n; n = n.parentNode ?? n.host) {
      if (n === element) return true;
    }
    return false;
  }

  /**
   * Vrai si quelque chose recouvre le champ entier : bandeau de cookies, fond
   * d'une fenêtre modale. L'icône a le z-index maximal, elle se dessinerait
   * par-dessus et proposerait de remplir un champ que l'utilisateur ne voit
   * pas. Un recouvrement **partiel** (l'étiquette flottante d'un champ Material,
   * typiquement) ne compte pas : il ne contient pas le rectangle du champ.
   */
  function champRecouvert(rect) {
    const dessus = premierPlan(rect.left + rect.width / 2, rect.top + rect.height / 2);
    if (dessus === null || porteLeChamp(dessus)) return false;
    const r = dessus.getBoundingClientRect();
    return r.left <= rect.left && r.right >= rect.right && r.top <= rect.top && r.bottom >= rect.bottom;
  }

  /**
   * Abscisse gauche de l'icône dans le champ.
   *
   * Deux façons dont un site occupe le bord droit d'un champ, deux réponses.
   * Celui qui réserve la place de son bouton « afficher le mot de passe » le
   * fait par `padding-right` : s'aligner sur ce retrait plutôt que sur le bord
   * suffit. Celui qui pose son bouton par-dessus sans rien réserver ne se voit
   * qu'au test de premier plan : on se range alors à sa gauche, trois fois au
   * plus (œil, puis gomme, puis indicateur de verrouillage majuscule).
   */
  function abscisseIcone(rect, taille) {
    const style = window.getComputedStyle(icone.champCible);
    const retrait =
      (parseFloat(style.paddingRight) || 0) + (parseFloat(style.borderRightWidth) || 0);
    let droite = rect.right - Math.max(retrait, MARGE_ICONE);
    const milieu = rect.top + rect.height / 2;
    for (let essai = 0; essai < 3; essai++) {
      const dessus = premierPlan(droite - taille / 2, milieu);
      if (dessus === null || porteLeChamp(dessus)) break;
      const r = dessus.getBoundingClientRect();
      // Plus large que la moitié du champ : pas un bouton du champ, mais un
      // recouvrement, que `champRecouvert` traite en cachant l'icône.
      if (r.width >= rect.width / 2) break;
      droite = r.left - MARGE_ICONE / 2;
    }
    // Champ trop étroit pour tout ce qui précède : retour au bord, plutôt
    // qu'une icône qui déborde à gauche du champ.
    if (droite - taille < rect.left + MARGE_ICONE) droite = rect.right - MARGE_ICONE;
    return droite - taille;
  }

  /**
   * Déplace l'icône sur un autre champ de connexion, s'il y en a un : c'est le
   * passage à l'étape suivante d'une connexion en deux étapes.
   *
   * Google, Microsoft et la plupart des pages montées par un cadriciel ne
   * rechargent pas la page entre l'identifiant et le mot de passe : elles
   * cachent le premier champ (sans toujours le retirer) et en affichent un
   * second. L'icône, créée une fois par page, restait attachée au champ caché
   * et le mot de passe n'en recevait jamais. `trouverChampAncre` ne retient
   * que des champs visibles, donc un champ différent qu'il désigne est bien
   * celui que l'utilisateur a maintenant sous les yeux.
   *
   * @returns {boolean} vrai si l'icône a changé de champ.
   */
  function reancrerIcone() {
    const suivant = trouverChampAncre();
    if (suivant === null || suivant === icone.champCible) return false;
    fermerIcone();
    construireIcone(suivant);
    return true;
  }

  /** Repositionne l'icône sur son champ, ou la cache s'il a quitté la fenêtre. */
  function positionnerIcone() {
    if (icone === null) return;
    if (!document.contains(icone.champCible)) {
      if (!reancrerIcone()) fermerIcone();
      return;
    }
    const rect = icone.champCible.getBoundingClientRect();
    const visible =
      rect.bottom > 0 && rect.top < window.innerHeight && rect.width > 20 && !champRecouvert(rect);
    if (!visible) {
      styler(icone.hote, { display: "none" });
      // Hors de la fenêtre ou sous un bandeau, `trouverChampAncre` redésigne le
      // même champ et rien ne bouge. Caché par l'étape suivante, il en désigne
      // un autre.
      reancrerIcone();
      return;
    }
    // Plancher à 20 px plutôt qu'à 16 : la marque est une illustration, pas un
    // pictogramme d'un seul trait, et en dessous de 20 px elle devient une
    // tache. Le plancher gagne donc contre la hauteur du champ, au prix d'un
    // léger débord sur un champ très bas — mieux vaut une icône lisible qui
    // dépasse d'un pixel qu'une icône à sa taille et illisible.
    const taille = Math.max(20, Math.min(24, rect.height - 6));
    const haut = rect.top + (rect.height - taille) / 2;
    const gauche = abscisseIcone(rect, taille);
    styler(icone.hote, {
      display: "block",
      top: `${haut}px`,
      left: `${gauche}px`,
      width: `${taille}px`,
      height: `${taille}px`,
    });
    // Un `transform` ou un `filter` sur <body> fait de lui le bloc conteneur
    // d'un `position: fixed` : l'icône se retrouve alors décalée de la
    // position du body. Mesurer où elle a atterri et compenser l'écart.
    const reel = icone.hote.getBoundingClientRect();
    if (Math.abs(reel.top - haut) > 0.5 || Math.abs(reel.left - gauche) > 0.5) {
      styler(icone.hote, { top: `${2 * haut - reel.top}px`, left: `${2 * gauche - reel.left}px` });
    }
  }

  /**
   * Suit le champ tant que l'icône existe.
   *
   * Le défilement et le redimensionnement ne suffisent pas : un champ bouge
   * aussi quand une fenêtre de connexion s'anime, qu'un message d'erreur
   * s'insère au-dessus, qu'une police finit de charger ou qu'un cadriciel
   * réaffiche le formulaire, et aucun de ces cas ne prévient. Une mesure par
   * image, et l'icône n'est réécrite que si le champ a bougé. Le contrôle des
   * recouvrements, plus coûteux, passe en plus toutes les 250 ms : un bandeau
   * qui apparaît ne déplace pas le champ.
   *
   * Plafond connu : une mesure par image sur chaque page de connexion (un
   * onglet en arrière-plan suspend déjà requestAnimationFrame). Passer à
   * ResizeObserver + MutationObserver si un profil montre un coût.
   */
  function suivreLeChamp(etat) {
    if (typeof requestAnimationFrame !== "function") return;
    let derniereCle = "";
    let dernierControle = 0;
    const boucle = (instant) => {
      if (icone !== etat) return; // fermée, ou remplacée par une autre
      const r = etat.champCible.getBoundingClientRect();
      const cle = `${r.top},${r.left},${r.width},${r.height}`;
      if (cle !== derniereCle || instant - dernierControle > 250) {
        derniereCle = cle;
        dernierControle = instant;
        positionnerIcone();
        positionnerPanneau();
      }
      requestAnimationFrame(boucle);
    };
    requestAnimationFrame(boucle);
  }

  function construireIcone(champCible) {
    const c = palette();
    const hote = document.createElement("div");
    // Marque nos propres hôtes : l'invite d'enregistrement et l'icône vivent
    // toutes deux dans `document.body`, et il faut pouvoir les distinguer sans
    // ouvrir leurs racines fantômes, qui sont fermées.
    hote.setAttribute("data-sidvault-role", "remplissage-rapide");
    styler(hote, { all: "initial", position: "fixed", "z-index": "2147483647" });
    const racine = hote.attachShadow({ mode: "closed" });
    habiller(racine);

    const bouton = document.createElement("button");
    bouton.type = "button";
    bouton.className = "sv-icone";
    bouton.title = "Remplir avec SidVault";
    bouton.setAttribute("aria-label", "Remplir avec SidVault");
    styler(bouton, {
      all: "initial",
      display: "flex",
      "align-items": "center",
      "justify-content": "center",
      width: "100%",
      height: "100%",
      cursor: "pointer",
      "border-radius": "6px",
      transition: "transform 110ms ease, box-shadow 110ms ease",
    });
    poserLaMarque(bouton, c);
    bouton.addEventListener("click", (evenement) => {
      evenement.preventDefault();
      evenement.stopPropagation();
      basculerPanneau();
    });

    racine.append(bouton);
    (document.body || document.documentElement).append(hote);
    icone = { hote, champCible, panneauHote: null };
    positionnerIcone();
    suivreLeChamp(icone);
  }

  function positionnerPanneau() {
    if (icone === null || icone.panneauHote === null) return;
    const rect = icone.champCible.getBoundingClientRect();
    styler(icone.panneauHote, {
      top: `${rect.bottom + 6}px`,
      left: `${Math.max(8, rect.right - 300)}px`,
    });
  }

  function construireStructurePanneau() {
    const c = palette();
    const hote = document.createElement("div");
    hote.setAttribute("data-sidvault-role", "remplissage-rapide");
    styler(hote, {
      all: "initial",
      position: "fixed",
      "z-index": "2147483647",
      width: "300px",
      "max-width": "calc(100vw - 16px)",
    });
    const racine = hote.attachShadow({ mode: "closed" });
    habiller(racine);

    const corps = document.createElement("div");
    corps.className = "sv-panneau";
    styler(corps, {
      background: c.fond,
      color: c.texte,
      border: `1px solid ${c.trait}`,
      "border-radius": "12px",
      "box-shadow": "0 1px 2px rgba(0,0,0,.2), 0 10px 30px rgba(0,0,0,.25)",
      padding: "5px",
      font: `13px/1.45 ${POLICE}`,
      "box-sizing": "border-box",
      "max-height": "268px",
      "overflow-y": "auto",
    });
    racine.append(corps);
    return { hote, corps };
  }

  function ligneMessage(texte) {
    const ligne = document.createElement("div");
    ligne.className = "sv-message";
    ligne.textContent = texte;
    styler(ligne, { padding: "10px 9px", color: palette().doux, "font-size": "12.5px" });
    return ligne;
  }

  function construireBoutonPanneau(texte, principal) {
    const c = palette();
    const b = document.createElement("button");
    b.type = "button";
    b.className = principal ? "sv-bouton sv-bouton--principal" : "sv-bouton";
    b.textContent = texte;
    styler(b, {
      all: "initial",
      display: "block",
      width: "100%",
      "box-sizing": "border-box",
      "text-align": "left",
      cursor: "pointer",
      "border-radius": "8px",
      padding: "9px 10px",
      // `all: initial` remet la police à celle par défaut du navigateur — un
      // romain à empattements, sur un panneau dont le corps déclare pourtant
      // Segoe UI. Les lignes du panneau s'affichaient donc dans une autre
      // police que le reste de l'extension, sans que personne l'ait choisi.
      // La déclarer ici est la seule façon de la récupérer après ce `initial`.
      font: `13px/1.45 ${POLICE}`,
      "font-weight": principal ? "600" : "400",
      color: principal ? c.accentTexte : c.texte,
      // La transition est un réglage statique, pas un état : elle a sa place
      // ici. La poser dans la feuille serait inutile — `all: initial`
      // ci-dessus met `transition-property` à `all` avec une durée nulle, et
      // cette déclaration en ligne l'emporterait sur la feuille.
      transition: "background-color 110ms ease, box-shadow 110ms ease, filter 110ms ease",
      // Le fond n'est posé que pour le bouton principal. Un `transparent` en
      // ligne sur les autres serait une déclaration **plus forte** que la
      // règle `:hover` de la feuille, qui ne prendrait donc jamais — sans rien
      // signaler. `all: initial` rend déjà le fond transparent : ne rien
      // écrire est ici la seule façon de laisser la feuille faire son travail.
      ...(principal ? { background: c.accent } : {}),
    });
    return b;
  }

  function construireLignePanneau(entree, corps) {
    const c = palette();
    const ligne = construireBoutonPanneau("", false);
    ligne.className = "sv-ligne";
    // Le liseré d'accent du survol se pose en `::before`, donc dans le flux
    // positionné de la ligne. Sans cette ancre, il se placerait par rapport à
    // la première ascendance positionnée — le corps du panneau — et glisserait
    // le long de la liste au lieu de tenir sa ligne.
    styler(ligne, { position: "relative", padding: "9px 10px 9px 11px" });

    const titre = document.createElement("div");
    titre.className = "sv-ligne-titre";
    titre.textContent = entree.title || "Sans titre";
    styler(titre, { "font-weight": "600" });

    const sous = document.createElement("div");
    sous.className = "sv-ligne-sous";
    sous.textContent = entree.username || "sans identifiant";
    styler(sous, { color: c.doux, "font-size": "11.5px" });

    // Le même repère que la fenêtre de l'extension (`popup.js`, `avatar`) :
    // l'initiale sur une couleur stable par titre, tirée de la gamme commune
    // (`theme-sidvault.js`, `couleurAvatar`), pour reconnaître un compte d'un
    // coup d'œil sans aucune image distante.
    const libelle = String(entree.title || entree.username || "?").trim();
    const couleur = theme?.couleurAvatar?.(libelle) ?? c.accent;
    const pastille = document.createElement("span");
    pastille.setAttribute("aria-hidden", "true");
    pastille.textContent = ([...libelle][0] ?? "?").toUpperCase();
    styler(pastille, {
      all: "initial",
      display: "inline-flex",
      "align-items": "center",
      "justify-content": "center",
      flex: "none",
      width: "30px",
      height: "30px",
      "border-radius": "9px",
      background: couleur,
      color: "#ffffff",
      font: `700 13px/1 ${POLICE}`,
    });

    const texte = document.createElement("div");
    styler(texte, { "min-width": "0", flex: "1" });
    texte.append(titre, sous);
    styler(ligne, { display: "flex", "align-items": "center", gap: "10px" });
    ligne.append(pastille, texte);

    // Le compte rempli à l'étape précédente d'une connexion en deux étapes,
    // que le service worker a placé en tête (`memoriserEtape`, service.js).
    // Le dire plutôt que seulement le trier : avec deux comptes du même site,
    // c'est ce qui évite de prendre l'autre à l'étape du mot de passe.
    if (entree.suite === true) {
      const mention = document.createElement("div");
      mention.className = "sv-ligne-suite";
      mention.textContent = "Choisi à l'étape précédente";
      styler(mention, { color: c.accent, "font-size": "11px", "margin-top": "2px" });
      texte.append(mention);
    }

    // Le survol et le focus sont désormais deux règles de la feuille
    // (`theme-sidvault.js`). Les simuler par `mouseenter`/`mouseleave` posait
    // un fond **en ligne**, qui aurait battu la feuille en silence — et ne
    // donnait rien au clavier, la souris étant le seul événement écouté.

    ligne.addEventListener("click", async () => {
      const monPanneau = icone?.panneauHote ?? null;
      ligne.disabled = true;
      styler(ligne, { opacity: "0.6" });
      let reponse;
      try {
        reponse = await chrome.runtime.sendMessage({ sujet: SUJET_REMPLIR_RAPIDE, id: entree.id });
      } catch {
        reponse = null;
      }
      if (icone === null || icone.panneauHote !== monPanneau) return;
      if (reponse?.ok) {
        fermerPanneau();
        return;
      }
      corps.textContent = "";
      corps.append(ligneMessage(reponse?.texte || "Le remplissage a échoué."));
    });

    return ligne;
  }

  /**
   * Peuple le panneau selon l'état rendu par `SUJET_CANDIDATS_RAPIDE`.
   *
   * Les trois façons de ne rien avoir à lister sont distinguées, et le texte
   * vient du service worker quand il en fournit un. Une seule phrase pour les
   * trois — « Agent SidVault injoignable » — envoyait dépanner un agent qui
   * répondait parfaitement, alors que la cause était ailleurs : origine non
   * remplissable, ou message refusé avant même d'atteindre l'agent.
   */
  function peuplerPanneau(corps, reponse) {
    corps.textContent = "";

    if (reponse === null || reponse === undefined) {
      corps.append(ligneMessage("SidVault n'a pas répondu."));
      return;
    }
    if (!reponse.ok || reponse.etat === null) {
      corps.append(
        ligneMessage(reponse.texte || "SidVault n'a pas pu établir l'état du coffre."),
      );
      return;
    }
    if (reponse.etat !== ETAT_DEVERROUILLE) {
      const bouton = construireBoutonPanneau("Déverrouiller…", true);
      bouton.addEventListener("click", () => demarrerDeverrouillage(corps));
      corps.append(bouton);
      return;
    }
    if (!Array.isArray(reponse.entrees) || reponse.entrees.length === 0) {
      corps.append(ligneMessage("Aucune entrée SidVault pour ce site."));
      return;
    }
    for (const entree of reponse.entrees) {
      corps.append(construireLignePanneau(entree, corps));
    }
  }

  /**
   * Réveille la fenêtre de déverrouillage de l'agent, puis relit les
   * candidats. L'agent ne répond à `SUJET_DEVERROUILLER_RAPIDE` qu'une fois
   * sa fenêtre native refermée (`docs/design.md` §7.1) — que le coffre soit
   * désormais ouvert ou toujours fermé, `peuplerPanneau` sait quoi en faire
   * dans les deux cas, sans qu'il faille distinguer ici.
   */
  async function demarrerDeverrouillage(corps) {
    const monPanneau = icone?.panneauHote ?? null;
    corps.textContent = "";
    corps.append(ligneMessage("En attente de la fenêtre de l'agent…"));

    let reponse;
    try {
      reponse = await chrome.runtime.sendMessage({ sujet: SUJET_DEVERROUILLER_RAPIDE });
    } catch {
      reponse = null;
    }
    if (icone === null || icone.panneauHote !== monPanneau) return;
    if (!reponse?.ok) {
      corps.textContent = "";
      corps.append(ligneMessage(reponse?.texte || "Le déverrouillage a échoué."));
      return;
    }

    corps.textContent = "";
    corps.append(ligneMessage("…"));
    let candidats;
    try {
      candidats = await chrome.runtime.sendMessage({ sujet: SUJET_CANDIDATS_RAPIDE });
    } catch {
      candidats = null;
    }
    if (icone === null || icone.panneauHote !== monPanneau) return;
    peuplerPanneau(corps, candidats);
  }

  async function basculerPanneau() {
    if (icone === null) return;
    if (icone.panneauHote !== null) {
      fermerPanneau();
      return;
    }
    const { hote: panneauHote, corps } = construireStructurePanneau();
    icone.panneauHote = panneauHote;
    (document.body || document.documentElement).append(panneauHote);
    positionnerPanneau();
    document.addEventListener("mousedown", surClicExterieur, true);
    document.addEventListener("keydown", surEchapPanneau, true);
    corps.append(ligneMessage("…"));

    let reponse;
    try {
      reponse = await chrome.runtime.sendMessage({ sujet: SUJET_CANDIDATS_RAPIDE });
    } catch {
      reponse = null;
    }
    // Fermé pendant l'attente, ou remplacé par un second clic : ne peuple pas
    // un panneau qui n'est plus le bon, ou plus là du tout.
    if (icone === null || icone.panneauHote !== panneauHote) return;
    peuplerPanneau(corps, reponse);
  }

  // Détection initiale, au chargement de la page — et un filet lors du
  // premier focus, pour les formulaires qu'un cadriciel monte après coup
  // (docs/extension.md, `modele-champs.js` : « cette partie ne sera jamais
  // terminée »). L'icône n'est de toute façon créée qu'une fois.
  //
  // Différée : `construireIcone` appelle `palette()`, qui lit `theme` et
  // `PALETTE_DE_REPLI`, définis plus bas dans ce fichier (`const`, jamais
  // hissés comme le sont les déclarations `function`). Appelée en synchrone
  // ici, à la toute première ligne exécutée du script, ça les lirait avant
  // leur initialisation. `setTimeout(…, 0)` suffit à différer au tour
  // suivant, une fois ces deux `const` posées par la fin de cette même
  // exécution synchrone.
  setTimeout(() => {
    const champInitial = trouverChampAncre();
    if (champInitial !== null) construireIcone(champInitial);
  }, 0);
  document.addEventListener(
    "focusin",
    () => {
      if (icone !== null) return;
      const champ = trouverChampAncre();
      if (champ !== null) construireIcone(champ);
    },
    true,
  );

  // Le panneau est ancré au champ : dès que la page bouge sous lui, il ment,
  // donc il se ferme. Son propre contenu défile pourtant (`overflow-y`), et ce
  // défilement-là remonte jusqu'ici en phase de capture — l'écarter, sinon la
  // liste se referme sous le doigt qui la parcourt.
  function surDefilement(evenement) {
    if (icone?.panneauHote != null && evenement.composedPath().includes(icone.panneauHote)) {
      return;
    }
    positionnerIcone();
    fermerPanneau();
  }

  window.addEventListener("scroll", surDefilement, { capture: true, passive: true });
  window.addEventListener("resize", () => {
    positionnerIcone();
    fermerPanneau();
  });

  /* ------------------------------------------------------------------ *
   * Proposition d'enregistrement
   * ------------------------------------------------------------------ */

  /**
   * Réclame au service worker de quoi afficher l'invite, et l'affiche.
   *
   * Le message qui a réveillé ce cadre ne portait rien du tout. Ce qui arrive ici
   * arrive en **réponse** à la demande de ce cadre, donc à lui seul, et ne comprend
   * pas le mot de passe : une origine, un nom d'utilisateur, et de quoi savoir si
   * l'entrée est déjà connue.
   */
  async function reclamerPuisProposer() {
    let proposition;
    try {
      proposition = await chrome.runtime.sendMessage({ sujet: SUJET_RECLAMER_PROPOSITION });
    } catch {
      // Le service worker n'a pas répondu : pas d'invite. Une invite qui ne peut
      // rien enregistrer est pire qu'aucune invite.
      return;
    }
    if (!proposition?.ok) return;
    afficherInvite(proposition);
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

  /*
   * Les couleurs viennent de `theme-sidvault.js`, chargé avant ce fichier :
   * elles y sont écrites une fois, sous les mêmes noms que `popup.css` et
   * `app.css`, et `tests/jetons.test.js` tient les trois d'accord. Elles
   * étaient recopiées ici en dur, ce qui faisait une troisième copie que rien
   * ne surveillait.
   *
   * Le repli n'est pas décoratif : si le thème manquait — fichier retiré de la
   * liste du manifeste, ordre de chargement inversé — l'ensemble des surfaces
   * injectées deviendrait invisible ou illisible sur une page sombre. Un
   * gestionnaire de mots de passe qui n'affiche plus son icône est un geste
   * offert qui ne se voit pas, exactement le défaut que `poserLaMarque`
   * traite pour le logo. D'où ces sept valeurs claires, qui ne servent
   * jamais quand le chargement est correct.
   */
  const PALETTE_DE_REPLI = {
    fond: "#ffffff",
    trait: "#b6c4c4",
    texte: "#122022",
    doux: "#4b5f62",
    accent: "#0d7a5f",
    accentTexte: "#ffffff",
    creux: "#e7eded",
  };

  const theme = globalThis.SidVaultTheme ?? null;

  /*
   * Mêmes replis, même raison : rien qui se télécharge, uniquement ce que
   * Windows fournit déjà. Une surface sans police déclarée hériterait de celle
   * de la page, qui peut être n'importe quoi.
   */
  const POLICE = theme?.POLICE ?? '"Segoe UI Variable Text", "Segoe UI", system-ui, sans-serif';
  const POLICE_MONO =
    theme?.POLICE_MONO ?? 'ui-monospace, "Cascadia Code", "Segoe UI Mono", Consolas, monospace';

  function palette() {
    return theme?.palette() ?? PALETTE_DE_REPLI;
  }

  /**
   * Pose la feuille d'apparence sur une racine fantôme.
   *
   * Tout ce qui tient l'encapsulation et la lisibilité est posé par
   * `styler()` sur les éléments eux-mêmes, avant cet appel. La feuille
   * n'ajoute que le vernis — survol, focus visible, transitions, `@media`.
   * Son échec est donc sans conséquence, et n'ouvre aucun chemin de repli :
   * voir `theme-sidvault.js` pour le partage exact et pour la mesure sous CSP
   * stricte qui le justifie.
   */
  function habiller(racine) {
    theme?.adopter(racine);
  }

  function bouton(texte, couleurs, principal) {
    const b = document.createElement("button");
    b.type = "button";
    b.className = principal ? "sv-b sv-b--principal" : "sv-b sv-b--discret";
    b.textContent = texte;
    styler(b, {
      font: "inherit",
      "font-size": "13px",
      "font-weight": principal ? "600" : "400",
      cursor: "pointer",
      "border-radius": "7px",
      border: `1px solid ${principal ? couleurs.accent : couleurs.trait}`,
      color: principal ? couleurs.accentTexte : couleurs.doux,
      padding: "6px 12px",
      // Un libellé de bouton ne se coupe pas : « Pas maintenant » sur deux
      // lignes donne un bouton deux fois plus haut que ses voisins, et se lit
      // comme deux mots sans rapport.
      "white-space": "nowrap",
      // Même raison qu'à `construireBoutonPanneau` : pas de fond en ligne sur
      // le bouton discret, sinon la règle `:hover` de la feuille ne mordrait
      // jamais.
      ...(principal ? { background: couleurs.accent } : {}),
    });
    return b;
  }

  /** Libellés et couleurs des cinq paliers, dans le même ordre que le score. */
  const LIBELLES_FORCE = ["très faible", "faible", "correct", "fort", "très fort"];
  const COULEURS_FORCE = ["#c0392b", "#c0392b", "#c9a24d", "#c9a24d", "#3a9d6f"];

  /**
   * Barre de force sous la ligne d'origine, ou `null` si `score` n'est pas un
   * palier exploitable — un service worker plus ancien que cette page ne
   * connaît pas encore `forceMotDePasse`, et l'invite doit rester utilisable
   * sans lui plutôt que d'afficher une barre absurde.
   */
  function construireIndicateurDeForce(score, couleurs) {
    if (!Number.isInteger(score) || score < 0 || score >= LIBELLES_FORCE.length) return null;

    const zone = document.createElement("div");
    styler(zone, {
      display: "flex",
      "align-items": "center",
      gap: "8px",
      "margin-bottom": "12px",
    });

    const piste = document.createElement("div");
    styler(piste, {
      flex: "1 1 auto",
      height: "5px",
      "border-radius": "3px",
      background: couleurs.creux,
      overflow: "hidden",
    });
    const remplissage = document.createElement("div");
    styler(remplissage, {
      height: "100%",
      width: `${(score + 1) * 20}%`,
      background: COULEURS_FORCE[score],
    });
    piste.append(remplissage);

    const etiquette = document.createElement("span");
    etiquette.textContent = LIBELLES_FORCE[score];
    styler(etiquette, { color: couleurs.doux, "font-size": "11.5px", "white-space": "nowrap" });

    zone.append(piste, etiquette);
    return zone;
  }

  /**
   * Affiche l'invite.
   *
   * `proposition` vient du service worker, en réponse à la réclamation de ce cadre.
   * Elle porte l'origine **où la saisie a eu lieu** et le nom d'utilisateur relevé
   * alors ; elle ne porte pas de mot de passe, et l'invite n'en a pas besoin.
   */
  function afficherInvite(proposition) {
    fermerInvite();
    fermerSuggestion();
    const c = palette();

    const hote = document.createElement("div");
    hote.setAttribute("aria-hidden", "false");
    styler(hote, { all: "initial", position: "static" });
    const racine = hote.attachShadow({ mode: "closed" });
    habiller(racine);

    const boite = document.createElement("div");
    boite.className = "sv-invite";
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
    const informative = proposition.action === "mise-a-jour";

    const titre = document.createElement("div");
    titre.textContent = informative ? "Entrée déjà connue" : "Enregistrer dans SidVault ?";
    styler(titre, { "font-weight": "600", "font-size": "15px", "margin-bottom": "6px" });

    /*
     * **L'origine, sur sa propre ligne, et toujours.**
     *
     * L'invite ne s'affiche plus forcément sur la page où le mot de passe a été
     * saisi : une connexion sur `accounts.exemple.fr` arrive couramment sur
     * `app.exemple.fr`, et c'est le service worker qui rapporte l'invite là. Une
     * invite qui demanderait « enregistrer ce mot de passe ? » sans dire pour qui,
     * posée sur une autre page que celle de la connexion, invite à la méprise — et
     * serait un cadeau fait à qui sait provoquer une redirection.
     */
    const ligneOrigine = document.createElement("div");
    ligneOrigine.textContent = proposition.origine;
    styler(ligneOrigine, {
      "font-weight": "600",
      "font-size": "13px",
      "word-break": "break-all",
      "margin-bottom": "6px",
    });

    const detail = document.createElement("div");
    detail.textContent = texteDeLInvite(proposition);
    styler(detail, { color: c.doux, "font-size": "13px", "margin-bottom": "12px" });

    // Le mot de passe qui a produit ce score est celui que le propriétaire
    // vient de taper à l'instant — il est déjà sous ses yeux dans le
    // formulaire qu'il vient de soumettre. Le montrer ici ne révèle donc rien
    // de nouveau ; ce que ce module ne reçoit jamais, en revanche, c'est le
    // mot de passe lui-même : seul `forceMotDePasse` (0 à 4) a traversé le
    // service worker (`propositions.js`, `forceApproximative`).
    const zoneForce = construireIndicateurDeForce(proposition.forceMotDePasse, c);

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
    champNom.value = proposition.identifiant || "";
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
    // `wrap` plutôt qu'un débordement : trois boutons de largeur variable ne
    // tiennent pas toujours sur une invite de 310 px, et « Pas maintenant » se
    // brisait alors en deux lignes **à l'intérieur** du bouton. Le `nowrap` de
    // `bouton()` garde chaque libellé entier ; celui-ci laisse le dernier
    // bouton passer dessous quand il le faut, ce qui reste lisible.
    styler(actions, { display: "flex", "flex-wrap": "wrap", gap: "8px" });

    const etat = document.createElement("div");
    styler(etat, { color: c.doux, "font-size": "12.5px", "margin-top": "10px" });
    etat.hidden = true;

    const valider = bouton("Enregistrer", c, true);
    const refuser = bouton(informative ? "Fermer" : "Pas maintenant", c, false);

    /*
     * **Rien n'est enregistré sans ce clic** (docs/design.md §6.3). Le bouton est
     * le seul chemin vers un message d'écriture, et il n'y en a pas d'autre dans ce
     * fichier — ce qui reste vrai maintenant que l'invite peut reparaître après une
     * navigation : elle reparaît en attendant un clic, elle ne s'y substitue pas.
     *
     * Le message n'emporte que le nom d'utilisateur, celui que le propriétaire vient
     * éventuellement de corriger. Le mot de passe et l'origine sont ceux que le
     * service worker tient déjà, et cette page-ci n'a pas voix au chapitre sur l'un
     * ni sur l'autre.
     */
    valider.addEventListener("click", async () => {
      valider.disabled = true;
      refuser.disabled = true;
      etat.hidden = false;
      etat.textContent = "Enregistrement…";
      let reponse;
      try {
        reponse = await chrome.runtime.sendMessage({
          sujet: SUJET_ENREGISTRER,
          identifiant: champNom.value,
        });
      } catch {
        reponse = { ok: false, texte: "Le service de l'extension n'a pas répondu." };
      }
      if (reponse?.ok) {
        etat.textContent = "Enregistré.";
        setTimeout(fermerInvite, 1400);
      } else {
        etat.textContent = reponse?.texte || "Échec de l'enregistrement.";
        refuser.disabled = false;
        refuser.textContent = "Fermer";
      }
    });

    // Un refus efface sur-le-champ ce que le service worker retenait : il n'a plus
    // à attendre l'échéance de ce qui vient de se faire dire non.
    refuser.addEventListener("click", () => {
      envoyerSansSuite({ sujet: SUJET_ABANDONNER });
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
    boite.append(titre, ligneOrigine, detail);
    if (!informative) {
      if (zoneForce !== null) boite.append(zoneForce);
      boite.append(ligneNom, champNom);
    }
    boite.append(actions, etat);
    racine.append(boite);
    (document.body || document.documentElement).append(hote);
    invite = { hote };
  }

  /**
   * Le texte de l'invite, sous la ligne d'origine.
   *
   * L'origine nommée est **celle de la saisie**, celle que le service worker a
   * relevée de l'expéditeur au moment de la capture. Quand la page affichée n'est
   * pas celle-là, l'invite le dit explicitement plutôt que de laisser deviner : le
   * propriétaire doit savoir pour quel site il enregistre, surtout quand ce n'est
   * pas le site qu'il a sous les yeux.
   */
  function texteDeLInvite(proposition) {
    const origine = proposition.origine;
    const ailleurs =
      origine !== location.origin
        ? ` Ce mot de passe a été saisi sur ${origine} ; cette page-ci est ${location.origin}. ` +
          "L'entrée est enregistrée pour l'origine de la saisie."
        : "";

    if (proposition.action === "mise-a-jour") {
      return (
        `Une entrée existe déjà pour ${origine} avec cet identifiant. SidVault ne la ` +
        "modifie pas depuis le navigateur : l'extension n'a pas le droit de lire la note " +
        "ni la graine TOTP de l'entrée, et les réécrire à vide les détruirait. Changez ce " +
        `mot de passe dans la fenêtre SidVault.${ailleurs}`
      );
    }
    if ((proposition.identifiant || "").trim().length === 0) {
      return `Aucun identifiant n'a été relevé lors de la connexion. Complétez-le avant d'enregistrer.${ailleurs}`;
    }
    return `Nouvelle entrée.${ailleurs}`;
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

    /*
     * **Le seul sujet qui ne passe pas par `cadreAutorise`, et il faut dire
     * pourquoi.** Les trois autres annoncent l'origine du document de premier
     * niveau et exigent qu'elle soit celle de ce cadre. Celui-ci réveille l'invite
     * d'enregistrement sur la page qui **suit** une connexion : l'origine de cette
     * page peut très légitimement différer de celle où le mot de passe a été saisi,
     * et comparer les deux ici ferait échouer exactement le cas que cette invite
     * existe pour servir.
     *
     * Ce qui remplace la comparaison : le message n'annonce rien — son gabarit n'a
     * aucun champ (`../arriere-plan/vers-la-page.js`) —, il ne part qu'à
     * `frameId: 0`, et ce cadre vérifie qu'il est bien celui de premier niveau. Un
     * cadre imbriqué qui recevrait ce réveil se tait, et n'a de toute façon rien
     * appris en le recevant.
     */
    if (message.sujet === SUJET_PROPOSITION) {
      if (window !== window.top) return undefined;
      reclamerPuisProposer();
      repondre({ ok: true });
      return true;
    }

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
