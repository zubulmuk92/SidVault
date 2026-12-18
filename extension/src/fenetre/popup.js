/*
 * Le code de la fenêtre de l'extension.
 *
 * Il n'a aucune autorité : tout ce qu'il fait est envoyer un sujet au service
 * worker, qui parle au relais, qui parle à l'agent, qui décide (docs/design.md
 * §5.1, §6.1). Aucun mot de passe du coffre n'entre ici : la liste affiche des
 * métadonnées, le mot de passe d'un remplissage va du service worker au script
 * de contenu sans passer par cette page, et il n'existe dans ce fichier aucun
 * champ où saisir un mot de passe maître.
 *
 * Deux valeurs y passent, et elles sont bornées :
 *  - le **code à usage unique** d'une entrée, sur clic, pour l'afficher avec
 *    son compte à rebours (`lireCodeTotp`, service.js). Un code, jamais la
 *    graine, et seulement pour une entrée du site de l'onglet : l'agent refuse
 *    les autres ;
 *  - le **mot de passe généré**, tiré ici même par `generateur-mdp.js` et jamais
 *    envoyé à personne.
 *
 * Aucune dépendance : ni cadriciel, ni bibliothèque de composants. Le contenu est
 * construit par `document.createElement` et les textes posés par `textContent`,
 * jamais par `innerHTML` : un titre d'entrée peut venir d'un import CSV, et rien
 * de ce qui vient du coffre n'est interprété comme du balisage.
 */

const $ = (id) => document.getElementById(id);
const SVG = "http://www.w3.org/2000/svg";

/** Onglet courant. Rempli une fois, au chargement. */
let onglet = null;

/** Dernier état connu, pour que les boutons sachent quoi refaire. */
let dernierEtat = null;

/* ------------------------------------------------------------------ *
 * Outils
 * ------------------------------------------------------------------ */

function annoncer(texte, genre = "succes", duree = 3200) {
  const boite = document.createElement("div");
  boite.className = `message ${genre}`;
  boite.textContent = texte;
  $("messages").append(boite);
  setTimeout(() => {
    boite.classList.add("sortie");
    setTimeout(() => boite.remove(), 220);
  }, duree);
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
 * C'est ici, et nulle part ailleurs, que l'URL de l'onglet est lue : au moment où
 * l'utilisateur vient d'ouvrir la fenêtre de l'extension, donc au moment où
 * `activeTab` est accordée. Cette URL vient d'une API du navigateur ; aucune
 * valeur envoyée par une page ne l'atteint (docs/design.md §6.2 point 3).
 */
async function ongletActif() {
  const [actif] = await chrome.tabs.query({ active: true, currentWindow: true });
  return actif ?? null;
}

/** Copie un texte. Rend vrai si le navigateur l'a accepté. */
async function copier(texte) {
  try {
    await navigator.clipboard.writeText(texte);
    return true;
  } catch {
    return false;
  }
}

/**
 * Avatar à l'initiale. La couleur vient de la gamme commune avec le panneau
 * injecté (`../contenu/theme-sidvault.js`, `couleurAvatar`) : un même compte a
 * la même couleur dans la fenêtre et dans la page.
 */
function avatar(texte) {
  const a = document.createElement("span");
  a.className = "avatar";
  a.setAttribute("aria-hidden", "true");
  const propre = String(texte || "?").trim();
  a.textContent = [...propre][0] ?? "?";
  const couleur = globalThis.SidVaultTheme?.couleurAvatar?.(propre);
  if (couleur) a.style.setProperty("--teinte-avatar", couleur);
  return a;
}

/* ------------------------------------------------------------------ *
 * Onglets
 * ------------------------------------------------------------------ */

function montrerPage(nom) {
  const generateur = nom === "generateur";
  $("page-comptes").hidden = generateur;
  $("page-generateur").hidden = !generateur;
  $("onglet-comptes").classList.toggle("actif", !generateur);
  $("onglet-generateur").classList.toggle("actif", generateur);
  $("onglet-comptes").setAttribute("aria-selected", String(!generateur));
  $("onglet-generateur").setAttribute("aria-selected", String(generateur));
  document.querySelector(".onglets").classList.toggle("generateur", generateur);
  if (generateur && $("mdp-genere").textContent === "") generer();
}

$("onglet-comptes").addEventListener("click", () => montrerPage("comptes"));
$("onglet-generateur").addEventListener("click", () => montrerPage("generateur"));

/* ------------------------------------------------------------------ *
 * Rendu de l'état
 * ------------------------------------------------------------------ */

function afficherEtat(etat) {
  dernierEtat = etat;
  $("squelette").hidden = true;

  $("bandeau-maquette").hidden = etat.maquette !== true;
  $("bouton-maquette").textContent = etat.maquette ? "Quitter la démo" : "Démonstration";

  const badge = $("etat-coffre");
  $("etat-texte").textContent = etat.joignable ? etat.libelleEtat : "agent injoignable";
  badge.classList.toggle("ouvert", etat.etat === "Unlocked");
  badge.classList.toggle("hors-ligne", !etat.joignable);

  $("site-hote").textContent = etat.hote || etat.origine || "Page sans origine";
  $("origine").textContent = etat.origine ?? "origine indéterminée";
  $("avatar-site").textContent = [...String(etat.hote || "?")][0] ?? "?";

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
        : "Le coffre est verrouillé.";
    $("bouton-deverrouiller").hidden = etat.etat === "NoVault";
  }

  const montrerCandidats = etat.joignable && etat.etat === "Unlocked" && etat.remplissable;
  $("volet-candidats").hidden = !montrerCandidats;
  if (montrerCandidats) rendreCandidats(etat);
}

/* ------------------------------------------------------------------ *
 * Liste des comptes, et recherche
 * ------------------------------------------------------------------ */

function correspond(entree, filtre) {
  if (filtre === "") return true;
  const meule = `${entree.title ?? ""} ${entree.username ?? ""} ${(entree.urls ?? []).join(" ")}`;
  return meule.toLowerCase().includes(filtre);
}

function rendreCandidats(etat) {
  const filtre = $("champ-recherche").value.trim().toLowerCase();
  const toutes = etat.exactes ?? [];
  const voisinesToutes = etat.voisines ?? [];
  // La recherche n'apparaît que si elle sert : à partir de trois comptes.
  $("recherche").hidden = toutes.length + voisinesToutes.length < 3;

  const exactes = toutes.filter((e) => correspond(e, filtre));
  const liste = $("liste-candidats");
  liste.replaceChildren();

  $("compte-candidats").textContent =
    filtre !== ""
      ? `${exactes.length} sur ${toutes.length}`
      : toutes.length === 1
        ? "1 compte pour ce site"
        : `${toutes.length} comptes pour ce site`;

  const sans = $("sans-candidat");
  if (exactes.length === 0) {
    sans.hidden = false;
    $("sans-candidat-texte").textContent =
      filtre !== "" ? "Aucun compte ne correspond à cette recherche." : "Aucun compte enregistré pour ce site.";
  } else {
    sans.hidden = true;
    exactes.forEach((entree, rang) => {
      const element = elementCandidat(entree, etat);
      element.style.animationDelay = `${Math.min(rang, 8) * 35}ms`;
      liste.append(element);
    });
  }

  const voisines = voisinesToutes.filter((e) => correspond(e, filtre));
  const bloc = $("voisines");
  bloc.hidden = voisines.length === 0;
  if (voisines.length > 0) {
    $("voisines-titre").textContent =
      voisines.length === 1
        ? "1 compte voisin, non proposé"
        : `${voisines.length} comptes voisins, non proposés`;
    const listeV = $("liste-voisines");
    listeV.replaceChildren();
    for (const entree of voisines) listeV.append(elementVoisine(entree));
  }
}

$("champ-recherche").addEventListener("input", () => {
  if (dernierEtat) rendreCandidats(dernierEtat);
});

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
    jeton.textContent = "2FA";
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

  const ligne = document.createElement("div");
  ligne.className = "candidat-ligne";
  ligne.append(avatar(entree.title || entree.username), ligneTexte(entree));

  const actions = document.createElement("div");
  actions.className = "candidat-actions";

  // Un remplissage n'a lieu que sur ce clic. Rien dans cette page ne remplit au
  // chargement, ni au survol (docs/design.md §6.3).
  const cible = etat.page?.ok === true;
  const remplir = document.createElement("button");
  remplir.type = "button";
  remplir.className = "primaire";
  remplir.textContent = "Remplir";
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
      annoncer(texteDuRemplissage(reponse));
      remplir.textContent = "Rempli";
    } else {
      annoncer(reponse?.texte ?? "Le service de l'extension n'a pas répondu.", "echec", 5000);
      remplir.disabled = false;
    }
  });

  if (entree.has_totp) {
    const deuxFacteurs = document.createElement("button");
    deuxFacteurs.type = "button";
    deuxFacteurs.className = "discret";
    deuxFacteurs.textContent = "Code";
    deuxFacteurs.title = "Afficher le code à usage unique";
    deuxFacteurs.addEventListener("click", () => basculerCode(li, entree, cible, deuxFacteurs));
    actions.append(deuxFacteurs);
  }
  actions.append(remplir);
  ligne.append(actions);
  li.append(ligne);
  return li;
}

function texteDuRemplissage(reponse) {
  if (reponse.mode === "deux-etapes") {
    return "Identifiant rempli. Le mot de passe viendra à l'étape suivante.";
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
  const ligne = document.createElement("div");
  ligne.className = "candidat-ligne";
  const texte = ligneTexte(entree);
  const origine = document.createElement("div");
  origine.className = "candidat-sous";
  origine.textContent = (entree.urls ?? [])[0] ?? "";
  texte.append(origine);
  ligne.append(avatar(entree.title || entree.username), texte);
  li.append(ligne);
  return li;
}

/* ------------------------------------------------------------------ *
 * Code à usage unique
 * ------------------------------------------------------------------ */

const PERIODE_TOTP = 30;
const CIRCONFERENCE = 2 * Math.PI * 12;

/** Ouvre ou ferme le bloc du code sous une ligne. */
function basculerCode(li, entree, cible, bouton) {
  const existant = li.querySelector(".code");
  if (existant) {
    existant.arreter?.();
    existant.remove();
    bouton.classList.remove("actif");
    return;
  }
  bouton.classList.add("actif");
  li.append(blocCode(entree, cible));
}

function blocCode(entree, cible) {
  const bloc = document.createElement("div");
  bloc.className = "code";

  const anneau = document.createElementNS(SVG, "svg");
  anneau.setAttribute("class", "code-anneau");
  anneau.setAttribute("viewBox", "0 0 30 30");
  const fond = document.createElementNS(SVG, "circle");
  fond.setAttribute("class", "code-anneau-fond");
  const reste = document.createElementNS(SVG, "circle");
  reste.setAttribute("class", "code-anneau-reste");
  for (const c of [fond, reste]) {
    c.setAttribute("cx", "15");
    c.setAttribute("cy", "15");
    c.setAttribute("r", "12");
  }
  reste.setAttribute("stroke-dasharray", String(CIRCONFERENCE));
  anneau.append(fond, reste);

  const valeur = document.createElement("span");
  valeur.className = "code-valeur";
  valeur.textContent = "··· ···";

  const actions = document.createElement("div");
  actions.className = "code-actions";
  const boutonCopier = document.createElement("button");
  boutonCopier.type = "button";
  boutonCopier.className = "discret";
  boutonCopier.textContent = "Copier";
  const boutonPoser = document.createElement("button");
  boutonPoser.type = "button";
  boutonPoser.className = "discret";
  boutonPoser.textContent = "Remplir";
  boutonPoser.disabled = !cible;
  if (!cible) boutonPoser.title = "Aucun champ de code trouvé sur cette page.";
  actions.append(boutonCopier, boutonPoser);

  bloc.append(anneau, valeur, actions);

  let code = "";
  let restant = 0;
  let minuterie = null;

  const peindre = () => {
    const fraction = Math.max(0, Math.min(1, restant / PERIODE_TOTP));
    reste.setAttribute("stroke-dashoffset", String(CIRCONFERENCE * (1 - fraction)));
    bloc.classList.toggle("urgent", restant <= 5);
  };

  const charger = async () => {
    const reponse = await demander("lireCodeTotp", { tabId: onglet.id, url: onglet.url, id: entree.id });
    if (!bloc.isConnected) return;
    if (!reponse?.ok) {
      valeur.textContent = "indisponible";
      annoncer(reponse?.texte ?? "Le service de l'extension n'a pas répondu.", "echec", 5000);
      bloc.arreter();
      return;
    }
    code = reponse.code;
    restant = reponse.secondes ?? PERIODE_TOTP;
    // Lisible d'un coup d'œil : « 123 456 » plutôt que « 123456 ».
    valeur.textContent = code.length === 6 ? `${code.slice(0, 3)} ${code.slice(3)}` : code;
    peindre();
  };

  bloc.arreter = () => clearInterval(minuterie);
  minuterie = setInterval(() => {
    if (!bloc.isConnected) return bloc.arreter();
    restant -= 1;
    if (restant <= 0) {
      void charger();
      return;
    }
    peindre();
  }, 1000);

  boutonCopier.addEventListener("click", async () => {
    if (code === "") return;
    annoncer((await copier(code)) ? "Code copié." : "Copie refusée par le navigateur.", "succes");
  });

  boutonPoser.addEventListener("click", async () => {
    boutonPoser.disabled = true;
    const reponse = await demander("codeTotp", { tabId: onglet.id, url: onglet.url, id: entree.id });
    if (reponse?.ok) {
      annoncer("Code posé dans le champ.");
    } else {
      annoncer(reponse?.texte ?? "Le service de l'extension n'a pas répondu.", "echec", 5000);
    }
    boutonPoser.disabled = false;
  });

  void charger();
  return bloc;
}

/* ------------------------------------------------------------------ *
 * Générateur
 * ------------------------------------------------------------------ */

const generateur = globalThis.SidVaultGenerateurMotDePasse;
const TAILLES = { minuscules: 26, majuscules: 26, chiffres: 10, symboles: 26 };

function options() {
  return {
    longueur: Number($("longueur").value),
    majuscules: $("opt-majuscules").checked,
    minuscules: $("opt-minuscules").checked,
    chiffres: $("opt-chiffres").checked,
    symboles: $("opt-symboles").checked,
    exclureAmbigus: $("opt-ambigus").checked,
  };
}

/** Entropie approximative, en bits : longueur × log2(taille de l'alphabet). */
function entropie(opts) {
  const alphabet = Object.entries(TAILLES)
    .filter(([cle]) => opts[cle])
    .reduce((somme, [, taille]) => somme + taille, 0);
  return alphabet > 1 ? Math.round(opts.longueur * Math.log2(alphabet)) : 0;
}

function peindreForce(bits) {
  const [libelle, couleur] =
    bits >= 100 ? ["Très fort", "--p-fort"] : bits >= 70 ? ["Fort", "--p-fort"] : bits >= 50 ? ["Moyen", "--p-moyen"] : ["Faible", "--p-faible"];
  const remplissage = $("force-remplissage");
  remplissage.style.width = `${Math.min(100, Math.round((bits / 128) * 100))}%`;
  remplissage.style.backgroundColor = `var(${couleur})`;
  $("force-texte").textContent = `${libelle} · ${bits} bits`;
}

/** Affiche le mot de passe, chiffres et symboles colorés pour se relire. */
function peindreMotDePasse(mdp) {
  const sortie = $("mdp-genere");
  sortie.replaceChildren();
  for (const c of mdp) {
    if (/[0-9]/.test(c) || !/[A-Za-z]/.test(c)) {
      const s = document.createElement("span");
      s.className = /[0-9]/.test(c) ? "chiffre" : "symbole";
      s.textContent = c;
      sortie.append(s);
    } else {
      sortie.append(c);
    }
  }
  sortie.classList.remove("neuf");
  void sortie.offsetWidth;
  sortie.classList.add("neuf");
}

let motDePasseCourant = "";

function generer() {
  const opts = options();
  $("longueur-valeur").textContent = String(opts.longueur);
  const mdp = generateur?.generer(opts) ?? null;
  if (mdp === null) {
    motDePasseCourant = "";
    $("mdp-genere").textContent = "Choisis au moins un type de caractères.";
    peindreForce(0);
    $("bouton-copier-mdp").disabled = true;
    return;
  }
  motDePasseCourant = mdp;
  peindreMotDePasse(mdp);
  peindreForce(entropie(opts));
  $("bouton-copier-mdp").disabled = false;
}

for (const id of ["longueur", "opt-majuscules", "opt-minuscules", "opt-chiffres", "opt-symboles", "opt-ambigus"]) {
  $(id).addEventListener("input", generer);
}
$("bouton-regenerer").addEventListener("click", generer);
$("bouton-copier-mdp").addEventListener("click", async () => {
  if (motDePasseCourant === "") return;
  annoncer((await copier(motDePasseCourant)) ? "Mot de passe copié." : "Copie refusée par le navigateur.");
});

/* ------------------------------------------------------------------ *
 * Proposition d'enregistrement
 *
 * La même que l'invite dans la page, reprise ici parce que celle-ci meurt
 * avec la page. La fenêtre ne reçoit que l'origine, l'identifiant et la
 * décision : jamais le mot de passe, que le service worker écrit lui-même.
 * ------------------------------------------------------------------ */

async function chargerProposition() {
  const bloc = $("proposition");
  const proposition = await demander("propositionFenetre", { tabId: onglet.id });
  if (!proposition?.ok) {
    bloc.hidden = true;
    return;
  }
  const connue = proposition.action === "mise-a-jour";
  $("proposition-titre").textContent = connue ? "Compte déjà enregistré" : "Enregistrer ce compte ?";
  $("proposition-origine").textContent = proposition.origine;
  const texte = $("proposition-texte");
  texte.hidden = !connue && !proposition.verrouille;
  texte.textContent = connue
    ? "Une entrée existe déjà avec cet identifiant. SidVault ne la modifie pas depuis le navigateur : changez ce mot de passe dans la fenêtre SidVault."
    : "Le coffre est verrouillé : SidVault demandera de le déverrouiller avant d'enregistrer.";
  $("proposition-champ").hidden = connue;
  $("proposition-identifiant").value = proposition.identifiant ?? "";
  $("proposition-enregistrer").hidden = connue;
  $("proposition-ignorer").textContent = connue ? "Fermer" : "Ignorer";
  bloc.hidden = false;
}

$("proposition-enregistrer").addEventListener("click", async () => {
  const bouton = $("proposition-enregistrer");
  bouton.disabled = true;
  const reponse = await demander("enregistrerPropositionFenetre", {
    tabId: onglet.id,
    identifiant: $("proposition-identifiant").value,
  });
  bouton.disabled = false;
  if (reponse?.ok) {
    $("proposition").hidden = true;
    annoncer("Compte enregistré dans SidVault.");
    await rafraichir();
    return;
  }
  annoncer(reponse?.texte ?? "Le service de l'extension n'a pas répondu.", "echec", 6000);
});

$("proposition-ignorer").addEventListener("click", async () => {
  await demander("abandonnerPropositionFenetre", { tabId: onglet.id });
  $("proposition").hidden = true;
});

/* ------------------------------------------------------------------ *
 * Actions du pied
 * ------------------------------------------------------------------ */

async function rafraichir() {
  const etat = await demander("etat", { tabId: onglet.id, url: onglet.url });
  if (etat === null) {
    $("squelette").hidden = true;
    $("erreur").hidden = false;
    $("erreur").textContent = "Le service de l'extension n'a pas répondu.";
    return;
  }
  afficherEtat(etat);
  await chargerProposition();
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
    $("squelette").hidden = true;
    $("origine").textContent = "aucun onglet actif";
    return;
  }
  await rafraichir();
})();
