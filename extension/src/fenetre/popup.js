/*
 * Le code de la fenêtre de l'extension.
 *
 * Il n'a aucune autorité : tout ce qu'il fait est envoyer un sujet au service
 * worker, qui parle au relais, qui parle à l'agent, qui décide (docs/design.md
 * §5.1, §6.1). Aucun secret n'entre ici — la liste affiche des métadonnées, le
 * mot de passe d'un remplissage va du service worker au script de contenu sans
 * passer par cette page, et il n'existe dans ce fichier aucun champ où saisir un
 * mot de passe maître.
 *
 * Aucune dépendance : ni cadriciel, ni bibliothèque de composants. Le contenu est
 * construit par `document.createElement` et les textes posés par `textContent`,
 * jamais par `innerHTML` — un titre d'entrée peut venir d'un import CSV, et rien
 * de ce qui vient du coffre n'est interprété comme du balisage.
 */

const $ = (id) => document.getElementById(id);

/** Onglet courant. Rempli une fois, au chargement. */
let onglet = null;

/** Dernier état connu, pour que les boutons sachent quoi refaire. */
let dernierEtat = null;

function annoncer(texte, genre = "succes", duree = 6000) {
  const boite = document.createElement("div");
  boite.className = `message ${genre}`;
  boite.textContent = texte;
  $("messages").append(boite);
  setTimeout(() => boite.remove(), duree);
}

/**
 * Envoie un sujet au service worker.
 *
 * Rend `null` quand le service worker n'a pas répondu du tout, ce qui est
 * différent d'une réponse d'échec : la première est une panne de l'extension, la
 * seconde un refus dont on connaît la raison.
 */
async function demander(sujet, extra = {}) {
  try {
    return await chrome.runtime.sendMessage({ sujet, ...extra });
  } catch {
    return null;
  }
}

/**
 * Onglet actif de la fenêtre courante.
 *
 * C'est ici, et nulle part ailleurs, que l'URL de l'onglet est lue — au moment où
 * l'utilisateur vient d'ouvrir la fenêtre de l'extension, donc au moment où
 * `activeTab` est accordée. Cette URL vient d'une API du navigateur ; aucune
 * valeur envoyée par une page ne l'atteint (docs/design.md §6.2 point 3).
 */
async function ongletActif() {
  const [actif] = await chrome.tabs.query({ active: true, currentWindow: true });
  return actif ?? null;
}

/* ------------------------------------------------------------------ *
 * Rendu
 * ------------------------------------------------------------------ */

function afficherEtat(etat) {
  dernierEtat = etat;

  $("bandeau-maquette").hidden = etat.maquette !== true;
  $("bouton-maquette").textContent = etat.maquette ? "Quitter la démo" : "Démonstration";

  const badge = $("etat-coffre");
  badge.textContent = etat.joignable ? etat.libelleEtat : "agent injoignable";
  badge.classList.toggle("ouvert", etat.etat === "Unlocked");

  $("origine").textContent = etat.origine ?? "origine indéterminée";

  const erreur = $("erreur");
  if (etat.texteEchec) {
    erreur.textContent = etat.texteEchec;
    erreur.hidden = false;
  } else if (!etat.remplissable) {
    erreur.textContent = etat.texteMotif;
    erreur.hidden = false;
  } else {
    erreur.hidden = true;
  }

  const verrouille = etat.joignable && etat.etat !== "Unlocked";
  $("volet-verrouille").hidden = !verrouille;
  if (verrouille) {
    $("consigne-verrouille").textContent =
      etat.etat === "NoVault"
        ? "Aucun coffre n'existe sur cette machine. Créez-le depuis SidVault : cette extension n'en est pas capable et ne doit pas l'être."
        : "Le coffre est verrouillé. SidVault peut ouvrir sa fenêtre de déverrouillage native.";
    $("bouton-deverrouiller").hidden = etat.etat === "NoVault";
  }

  const montrerCandidats = etat.joignable && etat.etat === "Unlocked" && etat.remplissable;
  $("volet-candidats").hidden = !montrerCandidats;
  if (montrerCandidats) rendreCandidats(etat);
}

function rendreCandidats(etat) {
  const liste = $("liste-candidats");
  liste.replaceChildren();

  const exactes = etat.exactes ?? [];
  $("compte-candidats").textContent =
    exactes.length === 1 ? "1 entrée pour cette origine" : `${exactes.length} entrées pour cette origine`;

  const sans = $("sans-candidat");
  if (exactes.length === 0) {
    sans.hidden = false;
    sans.textContent = "Aucune entrée n'a cette origine exacte.";
  } else {
    sans.hidden = true;
    for (const entree of exactes) liste.append(elementCandidat(entree, etat));
  }

  const voisines = etat.voisines ?? [];
  const bloc = $("voisines");
  bloc.hidden = voisines.length === 0;
  if (voisines.length > 0) {
    $("voisines-titre").textContent =
      voisines.length === 1
        ? "1 entrée voisine, non proposée"
        : `${voisines.length} entrées voisines, non proposées`;
    const listeV = $("liste-voisines");
    listeV.replaceChildren();
    for (const entree of voisines) listeV.append(elementVoisine(entree));
  }
}

function ligneTexte(entree) {
  const texte = document.createElement("div");
  texte.className = "candidat-texte";

  const titre = document.createElement("div");
  titre.className = "candidat-titre";
  const nom = document.createElement("span");
  nom.textContent = entree.title || "Sans titre";
  titre.append(nom);
  if (entree.has_totp) {
    const jeton = document.createElement("span");
    jeton.className = "jeton";
    jeton.textContent = "TOTP";
    titre.append(jeton);
  }

  const sous = document.createElement("div");
  sous.className = "candidat-sous";
  sous.textContent = entree.username || "sans identifiant";

  texte.append(titre, sous);
  return texte;
}

function elementCandidat(entree, etat) {
  const li = document.createElement("li");
  li.className = "candidat";
  li.append(ligneTexte(entree));

  const actions = document.createElement("div");
  actions.className = "candidat-actions";

  const remplir = document.createElement("button");
  remplir.type = "button";
  remplir.className = "primaire";
  remplir.textContent = "Remplir";

  // Un remplissage n'a lieu que sur ce clic. Rien dans cette page ne remplit au
  // chargement, ni au survol (docs/design.md §6.3).
  const cible = etat.page?.ok === true;
  if (!cible) {
    remplir.disabled = true;
    remplir.title =
      etat.page?.code === "cadre-tiers"
        ? "Le formulaire est dans un cadre d'origine tierce."
        : "Aucun champ d'identifiant ni de mot de passe trouvé sur cette page.";
  }

  remplir.addEventListener("click", async () => {
    remplir.disabled = true;
    const reponse = await demander("remplir", { tabId: onglet.id, url: onglet.url, id: entree.id });
    if (reponse?.ok) {
      annoncer(texteDuRemplissage(reponse), "succes", 4000);
      if (entree.has_totp && reponse.aCodeUnique) actions.append(boutonTotp(entree, actions));
      remplir.textContent = "Rempli";
    } else {
      annoncer(reponse?.texte ?? "Le service de l'extension n'a pas répondu.", "echec");
      remplir.disabled = false;
    }
  });

  actions.append(remplir);
  li.append(actions);
  return li;
}

function boutonTotp(entree, actions) {
  const b = document.createElement("button");
  b.type = "button";
  b.className = "discret";
  b.textContent = "Code TOTP";
  b.addEventListener("click", async () => {
    b.disabled = true;
    const reponse = await demander("codeTotp", { tabId: onglet.id, url: onglet.url, id: entree.id });
    if (reponse?.ok) {
      annoncer(
        reponse.secondes === null
          ? "Code posé dans le champ."
          : `Code posé dans le champ, valable encore ${reponse.secondes} s.`,
        "succes",
        4000,
      );
      b.textContent = "Posé";
    } else {
      annoncer(reponse?.texte ?? "Le service de l'extension n'a pas répondu.", "echec");
      b.disabled = false;
    }
    void actions;
  });
  return b;
}

function texteDuRemplissage(reponse) {
  if (reponse.mode === "deux-etapes") {
    return "Identifiant rempli. Cette page ne demande le mot de passe qu'à l'étape suivante.";
  }
  if (reponse.mode === "nouveau-mot-de-passe") {
    return "Formulaire de nouveau mot de passe rempli.";
  }
  if (reponse.rempli?.identifiant && reponse.rempli?.motDePasse) return "Identifiant et mot de passe remplis.";
  if (reponse.rempli?.motDePasse) return "Mot de passe rempli.";
  return "Identifiant rempli.";
}

function elementVoisine(entree) {
  const li = document.createElement("li");
  li.className = "candidat";
  li.append(ligneTexte(entree));
  const origine = document.createElement("div");
  origine.className = "candidat-sous";
  origine.textContent = (entree.urls ?? [])[0] ?? "";
  li.append(origine);
  return li;
}

/* ------------------------------------------------------------------ *
 * Actions du pied
 * ------------------------------------------------------------------ */

async function rafraichir() {
  const etat = await demander("etat", { tabId: onglet.id, url: onglet.url });
  if (etat === null) {
    $("erreur").hidden = false;
    $("erreur").textContent = "Le service de l'extension n'a pas répondu.";
    return;
  }
  afficherEtat(etat);
}

$("bouton-deverrouiller").addEventListener("click", async () => {
  const reponse = await demander("demanderDeverrouillage");
  annoncer(
    reponse?.texte ?? "Le service de l'extension n'a pas répondu.",
    reponse?.ok ? "succes" : "echec",
  );
  if (reponse?.ok) setTimeout(rafraichir, 900);
});

$("bouton-bureau").addEventListener("click", async () => {
  const reponse = await demander("ouvrirFenetreBureau");
  annoncer(
    reponse?.texte ?? "Le service de l'extension n'a pas répondu.",
    reponse?.ok ? "succes" : "echec",
  );
});

$("bouton-recharger").addEventListener("click", rafraichir);

// Bascule du transport de démonstration. Elle vit ici plutôt que dans un réglage
// persistant pour une raison précise : elle disparaît avec le service worker,
// donc elle ne peut pas rester allumée sans qu'on l'ait rallumée à la main.
$("bouton-maquette").addEventListener("click", async () => {
  const reponse = await demander("basculerMaquette", { actif: dernierEtat?.maquette !== true });
  if (reponse?.ok) await rafraichir();
});

(async function demarrer() {
  onglet = await ongletActif();
  if (onglet === null) {
    $("origine").textContent = "aucun onglet actif";
    return;
  }
  await rafraichir();
})();
