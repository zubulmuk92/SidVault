/*
 * Le code de la page. Il n'a aucune autorité : tout ce qu'il fait est appeler
 * une commande nommée de l'arrière-plan, qui la transmet à l'agent, qui décide
 * (docs/design.md §5.1). Rien n'est mis en cache ici, aucune décision n'est
 * prise ici, et il n'existe dans ce fichier aucun champ où saisir un mot de
 * passe maître — un moteur de rendu web n'a pas le droit d'en voir un
 * (docs/design.md §7.1).
 *
 * Aucune dépendance : ni cadriciel, ni bibliothèque de composants, ni feuille
 * de style tierce. La page est construite par `document.createElement` et les
 * textes posés par `textContent`, jamais par `innerHTML` — un titre d'entrée
 * peut venir d'un import CSV, et rien de ce qui vient du coffre n'est
 * interprété comme du balisage.
 */

const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;

const $ = (id) => document.getElementById(id);

/** Ce qui s'affiche à la place d'un secret non révélé. */
const MASQUE = "••••••••••••";

/* ------------------------------------------------------------------ *
 * État de la page
 *
 * `secretsAffiches` est le seul endroit où un secret réside dans ce
 * fichier, et il est vidé par `oublierLesSecrets()` dès que le volet se
 * referme ou que le coffre se verrouille.
 *
 * Une honnêteté nécessaire : en JavaScript, les chaînes sont immuables et
 * le ramasse-miettes seul décide quand la mémoire est réellement rendue.
 * Mettre la référence à `null` et vider le nœud du document est tout ce
 * qu'un code de page peut faire — c'est aussi pourquoi rien n'entre ici
 * sans avoir été réclamé nommément, et pourquoi la copie vers le
 * presse-papiers ne passe pas par cette page du tout.
 * ------------------------------------------------------------------ */
const etat = {
  ecran: null,
  entrees: [],
  dossiers: [],
  selection: null,
  secretsAffiches: { password: null, note: null },
  minuteurTotp: null,
  modeEdition: false,
  suppressionArmee: false,
};

/* ------------------------------------------------------------------ *
 * Messages passagers
 * ------------------------------------------------------------------ */

function annoncer(texte, genre = "succes", duree = 6000) {
  const boite = document.createElement("div");
  boite.className = `message ${genre}`;
  boite.textContent = texte;
  $("messages").append(boite);
  setTimeout(() => boite.remove(), duree);
}

/* ------------------------------------------------------------------ *
 * Appels vers l'arrière-plan
 * ------------------------------------------------------------------ */

/**
 * Appelle une commande.
 *
 * Rend `undefined` — et **jamais** `null` — quand l'appel a échoué, après avoir
 * traité l'erreur : soit un message passager, soit un retour à l'écran
 * d'accueil quand l'agent ou son coffre ne sont plus joignables, ce que dit le
 * champ `accueil` de l'erreur et jamais une comparaison de texte.
 *
 * Cette distinction n'est pas cosmétique. Plusieurs commandes rendent
 * légitimement `null` : une entrée sans mot de passe, une suppression réussie.
 * Confondre les deux ferait passer un succès pour une panne, et l'inverse.
 */
async function appeler(nom, args) {
  try {
    return await invoke(nom, args);
  } catch (erreur) {
    traiterErreur(erreur);
    return undefined;
  }
}

function traiterErreur(erreur) {
  const message =
    erreur && typeof erreur === "object" && erreur.message
      ? erreur.message
      : String(erreur);
  if (erreur && erreur.accueil) {
    oublierLesSecrets();
    annoncer(message, "echec");
    rafraichirEtat();
    return;
  }
  annoncer(message, "echec");
}

/* ------------------------------------------------------------------ *
 * Écrans
 * ------------------------------------------------------------------ */

async function rafraichirEtat() {
  let statut;
  try {
    // `etat_agent` ne renvoie jamais d'erreur métier — un agent absent est un
    // état, pas une panne. Ce filet ne couvre que la rupture du canal IPC
    // lui-même, qui n'arrive qu'à l'extinction de la fenêtre.
    statut = await invoke("etat_agent");
  } catch (erreur) {
    annoncer(String(erreur), "echec");
    return;
  }
  etat.ecran = statut.screen;

  if (statut.screen === "unlocked") {
    $("accueil").hidden = true;
    $("coffre").hidden = false;
    afficherAvertissementManifeste(statut);
    await rafraichirListe();
    return;
  }

  // Tout écran autre que « déverrouillé » ferme le coffre à l'écran : le
  // volet de détail et ce qu'il montrait disparaissent.
  fermerDetail();
  fermerFormulaire();
  fermerParametres();
  $("coffre").hidden = true;
  $("accueil").hidden = false;

  $("accueil-titre").textContent = statut.title;
  $("accueil-consigne").textContent = statut.guidance;
  $("accueil-pipe").textContent = statut.pipe;
  basculer($("accueil-detail"), statut.failure);
  basculer($("accueil-manifeste"), statut.manifest_warning);
  $("accueil-aide").hidden = true;
  // Rien à déverrouiller quand aucun agent ne répond ou qu'aucun coffre
  // n'existe : proposer le geste serait promettre ce qui ne peut pas aboutir.
  $("bouton-deverrouiller").hidden = statut.screen !== "locked";
}

function basculer(noeud, texte) {
  noeud.textContent = texte ?? "";
  noeud.hidden = !texte;
}

function afficherAvertissementManifeste(statut) {
  // Le mode « développement » du manifeste d'empreintes doit être relayé, pas
  // tu (docs/j2a-spec.md §4.2.1) : il est annoncé une fois, au premier
  // déverrouillage vu par cette fenêtre, plutôt qu'en bandeau permanent.
  if (statut.manifest_warning && !afficherAvertissementManifeste.deja) {
    afficherAvertissementManifeste.deja = true;
    annoncer(statut.manifest_warning, "", 14000);
  }
}

/* ------------------------------------------------------------------ *
 * Liste des entrées — métadonnées seulement
 * ------------------------------------------------------------------ */

async function rafraichirListe() {
  const reponse = await appeler("lister_entrees", {
    recherche: $("recherche").value,
  });
  if (reponse === undefined) return;

  etat.entrees = reponse.entries;
  etat.dossiers = reponse.folders;
  remplirDossiers(reponse.folders);

  const liste = $("liste");
  liste.replaceChildren();
  for (const entree of reponse.entries) {
    liste.append(construireLigne(entree));
  }

  $("liste-vide").hidden = reponse.entries.length > 0;
  $("compte").textContent =
    reponse.entries.length === reponse.total
      ? `${reponse.total} ${reponse.total === 1 ? "entrée" : "entrées"}`
      : `${reponse.entries.length} sur ${reponse.total}`;

  // La sélection a peut-être disparu (suppression, recherche restreinte) : la
  // fiche ne doit pas rester affichée pour une entrée qui n'est plus là.
  if (etat.selection && !reponse.entries.some((e) => e.id === etat.selection.id)) {
    fermerDetail();
  } else if (etat.selection) {
    marquerSelection(etat.selection.id);
  }
}

function construireLigne(entree) {
  const item = document.createElement("li");
  const bouton = document.createElement("button");
  bouton.type = "button";
  bouton.className = "entree";
  bouton.dataset.id = entree.id;

  const titre = document.createElement("div");
  titre.className = "entree-titre";
  const nom = document.createElement("span");
  nom.textContent = entree.title;
  titre.append(nom);
  if (entree.has_totp) {
    const jeton = document.createElement("span");
    jeton.className = "jeton";
    jeton.textContent = "TOTP";
    jeton.title = "Cette entrée porte un générateur de codes à usage unique";
    titre.append(jeton);
  }
  if (entree.kind === "secure-note") {
    const jeton = document.createElement("span");
    jeton.className = "jeton";
    jeton.textContent = "NOTE";
    titre.append(jeton);
  }

  const sous = document.createElement("div");
  sous.className = "entree-sous";
  // Jamais un secret dans la liste : identifiant et dossier sont des
  // métadonnées, et ce sont les seules choses qui aident à départager deux
  // comptes sur un même site.
  sous.textContent = [entree.username, entree.folder].filter(Boolean).join(" · ");

  bouton.append(titre, sous);
  bouton.addEventListener("click", () => ouvrirDetail(entree.id));
  item.append(bouton);
  return item;
}

function marquerSelection(id) {
  for (const bouton of document.querySelectorAll(".entree")) {
    bouton.setAttribute("aria-current", String(bouton.dataset.id === id));
  }
}

function remplirDossiers(dossiers) {
  const liste = $("dossiers");
  liste.replaceChildren();
  for (const dossier of dossiers) {
    const option = document.createElement("option");
    option.value = dossier;
    liste.append(option);
  }
}

/* ------------------------------------------------------------------ *
 * Volet de détail
 * ------------------------------------------------------------------ */

function ouvrirDetail(id) {
  const entree = etat.entrees.find((e) => e.id === id);
  if (!entree) return;

  // Changer d'entrée efface ce que l'entrée précédente avait révélé.
  oublierLesSecrets();
  etat.selection = entree;
  etat.suppressionArmee = false;
  marquerSelection(id);

  $("detail-accueil").hidden = true;
  const fiche = $("fiche");
  fiche.hidden = false;
  fiche.replaceChildren(...construireFiche(entree));

  if (entree.has_totp) {
    demarrerTotp(entree.id);
  }
}

function construireFiche(entree) {
  const morceaux = [];

  const chapeau = document.createElement("div");
  chapeau.className = "chapeau";
  const titre = document.createElement("h2");
  titre.textContent = entree.title;
  chapeau.append(titre);
  if (entree.folder) {
    const dossier = document.createElement("span");
    dossier.className = "jeton";
    dossier.textContent = entree.folder;
    chapeau.append(dossier);
  }
  for (const etiquette of entree.tags) {
    const jeton = document.createElement("span");
    jeton.className = "jeton";
    jeton.textContent = etiquette;
    chapeau.append(jeton);
  }
  morceaux.push(chapeau);

  const dates = document.createElement("p");
  dates.className = "meta-dates";
  dates.textContent = `Modifiée le ${entree.updated_at} — créée le ${entree.created_at}`;
  morceaux.push(dates);

  if (entree.username) {
    morceaux.push(blocTexte("Identifiant", entree.username));
  }
  if (entree.urls.length > 0) {
    morceaux.push(blocTexte("URLs", entree.urls.join("\n")));
  }

  morceaux.push(blocSecret("Mot de passe", "password", entree.id));

  if (entree.has_totp) {
    morceaux.push(blocTotp());
  }

  morceaux.push(blocSecret("Note", "note", entree.id));
  morceaux.push(blocActions(entree));
  return morceaux;
}

function blocTexte(etiquette, valeur) {
  const bloc = document.createElement("div");
  bloc.className = "bloc";
  const titre = document.createElement("div");
  titre.className = "bloc-etiquette";
  titre.textContent = etiquette;
  const contenu = document.createElement("div");
  // Classe plutôt qu'attribut « style » : la Content-Security-Policy
  // n'autorise pas « unsafe-inline » pour les styles, et un style en ligne
  // serait silencieusement ignoré.
  contenu.className = "valeur pre";
  contenu.textContent = valeur;
  bloc.append(titre, contenu);
  return bloc;
}

/**
 * Bloc d'un champ secret. **Rien n'est demandé à l'agent en le construisant** :
 * il affiche des points, et il faut un clic sur « Révéler » pour qu'une valeur
 * existe (docs/design.md §5.1 — une révélation est nominative et journalisée).
 * Ni le survol, ni l'ouverture du volet ne révèlent quoi que ce soit.
 */
function blocSecret(etiquette, champ, id) {
  const bloc = document.createElement("div");
  bloc.className = "bloc";

  const titre = document.createElement("div");
  titre.className = "bloc-etiquette";
  titre.textContent = etiquette;

  const rangee = document.createElement("div");
  rangee.className = "secret";

  const valeur = document.createElement("div");
  valeur.className = "secret-valeur secret-masque";
  valeur.textContent = MASQUE;
  valeur.dataset.champ = champ;

  const reveler = document.createElement("button");
  reveler.type = "button";
  reveler.className = "secondaire bouton-reveler";
  reveler.textContent = "Révéler";
  reveler.addEventListener("click", async () => {
    if (etat.secretsAffiches[champ] !== null) {
      // Deuxième clic : on remasque, et la valeur quitte le document.
      etat.secretsAffiches[champ] = null;
      valeur.textContent = MASQUE;
      valeur.classList.add("secret-masque");
      reveler.textContent = "Révéler";
      return;
    }
    const secret = await appeler("reveler", { id, champ });
    if (secret === undefined) return;
    if (secret === null) {
      annoncer("Cette entrée ne porte pas ce champ.", "");
      return;
    }
    etat.secretsAffiches[champ] = secret;
    valeur.textContent = secret;
    valeur.classList.remove("secret-masque");
    reveler.textContent = "Masquer";
  });

  const copier = document.createElement("button");
  copier.type = "button";
  copier.className = "secondaire";
  copier.textContent = "Copier";
  copier.addEventListener("click", async () => {
    // Le secret ne passe pas par cette page : la commande reçoit un
    // identifiant, et c'est l'arrière-plan qui le demande à l'agent puis le
    // dépose dans le presse-papiers avec ses marqueurs d'exclusion
    // (docs/design.md §7.4).
    const recu = await appeler("copier", { id, champ });
    if (recu !== undefined && recu !== null) annoncer(recu.message);
  });

  rangee.append(valeur, reveler, copier);
  bloc.append(titre, rangee);
  return bloc;
}

function blocTotp() {
  const bloc = document.createElement("div");
  bloc.className = "bloc";
  const titre = document.createElement("div");
  titre.className = "bloc-etiquette";
  titre.textContent = "Code à usage unique";

  const rangee = document.createElement("div");
  rangee.className = "totp";

  const anneau = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  anneau.setAttribute("class", "anneau");
  anneau.setAttribute("viewBox", "0 0 34 34");
  const piste = document.createElementNS("http://www.w3.org/2000/svg", "circle");
  piste.setAttribute("class", "piste");
  piste.setAttribute("cx", "17");
  piste.setAttribute("cy", "17");
  piste.setAttribute("r", "14");
  const part = document.createElementNS("http://www.w3.org/2000/svg", "circle");
  part.setAttribute("class", "part");
  part.setAttribute("cx", "17");
  part.setAttribute("cy", "17");
  part.setAttribute("r", "14");
  part.id = "totp-part";
  anneau.append(piste, part);

  const code = document.createElement("span");
  code.className = "totp-code";
  code.id = "totp-code";
  code.textContent = "······";

  const secondes = document.createElement("span");
  secondes.className = "totp-secondes";
  secondes.id = "totp-secondes";

  rangee.append(anneau, code, secondes);
  bloc.append(titre, rangee);
  return bloc;
}

function blocActions(entree) {
  const bloc = document.createElement("div");
  bloc.className = "actions-fiche";

  const modifier = document.createElement("button");
  modifier.type = "button";
  modifier.className = "secondaire";
  modifier.textContent = "Modifier";
  modifier.addEventListener("click", () => ouvrirFormulaire(entree));

  const supprimer = document.createElement("button");
  supprimer.type = "button";
  supprimer.className = "danger-discret espace";
  supprimer.textContent = "Supprimer";
  supprimer.addEventListener("click", async () => {
    // Confirmation en deux temps, dans la page : une suppression est
    // irréversible et ne doit pas partir sur un clic distrait.
    if (!etat.suppressionArmee) {
      etat.suppressionArmee = true;
      supprimer.textContent = "Confirmer la suppression";
      return;
    }
    const fait = await appeler("supprimer_entree", { id: entree.id });
    etat.suppressionArmee = false;
    supprimer.textContent = "Supprimer";
    if (fait === undefined) return;
    annoncer(`« ${entree.title} » a été supprimée du coffre.`);
    fermerDetail();
    await rafraichirListe();
  });

  bloc.append(modifier, supprimer);
  return bloc;
}

function fermerDetail() {
  arreterTotp();
  oublierLesSecrets();
  etat.selection = null;
  etat.suppressionArmee = false;
  const fiche = $("fiche");
  if (fiche) {
    fiche.replaceChildren();
    fiche.hidden = true;
  }
  const accueil = $("detail-accueil");
  if (accueil) accueil.hidden = false;
  marquerSelection(null);
}

/**
 * Efface tout secret révélé, du document comme des variables de ce fichier.
 * Appelée quand le volet se referme, quand on change d'entrée, et quand le
 * coffre se verrouille — y compris lorsqu'il se verrouille tout seul.
 */
function oublierLesSecrets() {
  etat.secretsAffiches.password = null;
  etat.secretsAffiches.note = null;
  for (const noeud of document.querySelectorAll(".secret-valeur")) {
    noeud.textContent = MASQUE;
    noeud.classList.add("secret-masque");
  }
  for (const bouton of document.querySelectorAll(".bouton-reveler")) {
    bouton.textContent = "Révéler";
  }
  const code = $("totp-code");
  if (code) code.textContent = "······";
}

/* ------------------------------------------------------------------ *
 * TOTP
 *
 * Le code est redemandé à l'agent chaque seconde plutôt que décompté ici :
 * une page qui décompte elle-même dérive dès que le système met son
 * minuteur en sommeil, et elle afficherait alors un code périmé sous un
 * décompte rassurant. Le calcul appartient à l'agent (docs/design.md §6.6).
 * ------------------------------------------------------------------ */

function demarrerTotp(id) {
  arreterTotp();
  const battement = async () => {
    if (!etat.selection || etat.selection.id !== id) {
      arreterTotp();
      return;
    }
    const totp = await appeler("code_totp", { id });
    if (totp === undefined || totp === null) return;
    const code = $("totp-code");
    const secondes = $("totp-secondes");
    const part = $("totp-part");
    if (!code || !secondes || !part) return;
    code.textContent = totp.code;
    secondes.textContent = `${totp.seconds_remaining} s`;
    const perimetre = 2 * Math.PI * 14;
    part.setAttribute("stroke-dasharray", String(perimetre));
    part.setAttribute(
      "stroke-dashoffset",
      String(perimetre * (1 - totp.progress / 100)),
    );
  };
  battement();
  etat.minuteurTotp = setInterval(battement, 1000);
}

function arreterTotp() {
  if (etat.minuteurTotp !== null) {
    clearInterval(etat.minuteurTotp);
    etat.minuteurTotp = null;
  }
}

/* ------------------------------------------------------------------ *
 * Formulaire
 * ------------------------------------------------------------------ */

function ouvrirFormulaire(entree) {
  etat.modeEdition = Boolean(entree);
  $("formulaire-titre").textContent = entree
    ? "Modifier l'entrée"
    : "Nouvelle entrée";
  $("formulaire").dataset.id = entree ? entree.id : "";

  $("f-titre").value = entree ? entree.title : "";
  $("f-nature").value = entree ? entree.kind : "login";
  $("f-identifiant").value = entree ? entree.username ?? "" : "";
  $("f-urls").value = entree ? entree.urls.join("\n") : "";
  $("f-dossier").value = entree ? entree.folder ?? "" : "";
  $("f-etiquettes").value = entree ? entree.tags.join(", ") : "";
  $("f-totp").value = "";

  // Ni le mot de passe ni la note ne sont relus pour remplir ce formulaire :
  // laisser le champ vide veut dire « garde la valeur actuelle », et c'est
  // l'arrière-plan qui la redemande à l'agent au moment d'enregistrer. Un
  // secret que personne n'a demandé n'entre pas dans cette page.
  $("f-mot-de-passe").value = "";
  $("f-mot-de-passe").type = "password";
  $("f-voir").textContent = "Afficher";
  $("f-note").value = "";
  $("f-conserve").hidden = !etat.modeEdition;
  $("f-conserve-note").hidden = !etat.modeEdition;

  const avertissement = $("f-totp-avertissement");
  if (entree && entree.has_totp) {
    avertissement.hidden = false;
    avertissement.textContent =
      "Cette entrée porte un générateur TOTP. Le protocole ne permet pas d'en " +
      "relire les paramètres (nombre de chiffres, pas, fonction de " +
      "condensation) : l'enregistrer depuis cette fenêtre l'effacerait. " +
      "Ressaisissez son URI otpauth:// ci-dessus pour la remplacer, ou " +
      "modifiez cette entrée depuis un terminal avec « sidvault edit ».";
  } else {
    avertissement.hidden = true;
  }

  $("formulaire-erreur").hidden = true;
  $("voile").hidden = false;
  $("f-titre").focus();
}

function fermerFormulaire() {
  const voile = $("voile");
  if (!voile || voile.hidden) return;
  // Le formulaire a pu contenir un mot de passe que son propriétaire vient de
  // taper ou de tirer : les champs sont vidés en le refermant.
  $("f-mot-de-passe").value = "";
  $("f-note").value = "";
  $("f-totp").value = "";
  voile.hidden = true;
  etat.modeEdition = false;
}

/** Champ vide : `null`. En modification, `null` veut dire « conserver ». */
function valeurOuNull(valeur) {
  return valeur === "" ? null : valeur;
}

async function enregistrer(evenement) {
  evenement.preventDefault();
  const id = $("formulaire").dataset.id;
  const formulaire = {
    id: id === "" ? null : id,
    kind: $("f-nature").value,
    title: $("f-titre").value,
    username: $("f-identifiant").value,
    urls: $("f-urls").value,
    folder: $("f-dossier").value,
    tags: $("f-etiquettes").value,
    password: valeurOuNull($("f-mot-de-passe").value),
    note: valeurOuNull($("f-note").value),
    totp: $("f-totp").value,
  };

  let enregistre;
  try {
    enregistre = await invoke("enregistrer_entree", { formulaire });
  } catch (erreur) {
    // Une erreur de saisie ou un refus de l'agent s'affiche dans le
    // formulaire, à côté de ce qu'il faut corriger, jamais en message
    // passager qui disparaîtrait avant d'être lu.
    const boite = $("formulaire-erreur");
    boite.textContent =
      erreur && erreur.message ? erreur.message : String(erreur);
    boite.hidden = false;
    if (erreur && erreur.accueil) {
      fermerFormulaire();
      traiterErreur(erreur);
    }
    return;
  }

  const titre = $("f-titre").value.trim();
  fermerFormulaire();
  await rafraichirListe();
  annoncer(`« ${titre} » est enregistrée.`);
  if (enregistre) ouvrirDetail(enregistre);
}

async function tirerUnMotDePasse() {
  const phrase = $("onglet-phrase").classList.contains("actif");
  const options = phrase
    ? {
        word_count: Number($("g-mots").value),
        separator: $("g-separateur").value,
        capitalize: $("g-capitales").checked,
        append_digit: $("g-chiffre-final").checked,
      }
    : {
        length: Number($("g-longueur").value),
        lowercase: $("g-minuscules").checked,
        uppercase: $("g-majuscules").checked,
        digits: $("g-chiffres").checked,
        symbols: $("g-symboles").checked,
        exclude_ambiguous: $("g-ambigus").checked,
      };

  let valeur;
  try {
    valeur = await invoke(
      phrase ? "generer_phrase_de_passe" : "generer_mot_de_passe",
      { options },
    );
  } catch (erreur) {
    const boite = $("formulaire-erreur");
    boite.textContent =
      erreur && erreur.message ? erreur.message : String(erreur);
    boite.hidden = false;
    return;
  }

  // La valeur tirée est montrée : son propriétaire doit pouvoir la relire
  // avant d'enregistrer. Elle est affichée en clair pour cette raison, et le
  // champ est vidé dès que le formulaire se referme.
  $("f-mot-de-passe").value = valeur;
  $("f-mot-de-passe").type = "text";
  $("f-voir").textContent = "Masquer";
  $("formulaire-erreur").hidden = true;
  $("f-conserve").hidden = true;
}

/* ------------------------------------------------------------------ *
 * Paramètres
 * ------------------------------------------------------------------ */

async function ouvrirParametres() {
  $("voile-parametres").hidden = false;
  await rafraichirMachines();
  await rafraichirPortefeuilles();
}

function fermerParametres() {
  $("voile-parametres").hidden = true;
  // Sans ça, une réouverture ultérieure afficherait un instant les machines
  // et les portefeuilles du coffre déverrouillé précédent, le temps que
  // `rafraichirMachines`/`rafraichirPortefeuilles` reçoivent la vraie liste.
  $("liste-machines").textContent = "";
  $("liste-portefeuilles").textContent = "";
}

async function rafraichirMachines() {
  const machines = await appeler("lister_machines");
  if (machines === undefined) return;

  const liste = $("liste-machines");
  liste.textContent = "";
  $("machines-vide").hidden = machines.length > 0;

  for (const machine of machines) {
    const item = document.createElement("li");
    item.textContent = `Machine ${machine.label_id}`;
    liste.append(item);
  }
}

async function rafraichirPortefeuilles() {
  const portefeuilles = await appeler("lister_portefeuilles");
  if (portefeuilles === undefined) return;

  const liste = $("liste-portefeuilles");
  liste.textContent = "";
  $("portefeuilles-vide").hidden = portefeuilles.length > 0;

  for (const portefeuille of portefeuilles) {
    const item = document.createElement("li");
    const libelle = document.createElement("span");
    libelle.textContent = portefeuille.address
      ? `${portefeuille.title} — ${portefeuille.address}`
      : portefeuille.title;
    const boutonReveler = document.createElement("button");
    boutonReveler.type = "button";
    boutonReveler.className = "discret";
    boutonReveler.textContent = "Révéler la phrase…";
    boutonReveler.addEventListener("click", async () => {
      const ouverte = await appeler("ouvrir_revelation_portefeuille", {
        id: portefeuille.id,
      });
      // `undefined` : l'appel a échoué et `traiterErreur` l'a déjà dit.
      if (ouverte === undefined) return;
      // `false` : le sous-processus s'est terminé sur un code non nul. On ne
      // sait pas lequel — le message ne prétend donc pas connaître la cause.
      if (!ouverte) {
        annoncer("La fenêtre de révélation ne s'est pas ouverte comme prévu.", "echec");
      }
    });
    item.append(libelle, boutonReveler);
    liste.append(item);
  }
}

async function exporterLeCoffre() {
  const { save } = window.__TAURI__.dialog;
  const destination = await save({
    defaultPath: `sidvault-${nomDeFichierHorodate()}.svault`,
    filters: [{ name: "Coffre SidVault", extensions: ["svault"] }],
  });
  if (!destination) return;

  const fait = await appeler("exporter_coffre", { destination });
  if (fait === undefined) return;
  annoncer(`Coffre exporté vers ${destination}.`);
}

/** Date du jour au format `AAAA-MM-JJ`, pour le nom de fichier suggéré. */
function nomDeFichierHorodate() {
  const maintenant = new Date();
  const deuxChiffres = (n) => String(n).padStart(2, "0");
  return `${maintenant.getFullYear()}-${deuxChiffres(maintenant.getMonth() + 1)}-${deuxChiffres(maintenant.getDate())}`;
}

/* ------------------------------------------------------------------ *
 * Câblage
 * ------------------------------------------------------------------ */

function cabler() {
  $("bouton-reverifier").addEventListener("click", rafraichirEtat);

  $("bouton-deverrouiller").addEventListener("click", async () => {
    // L'agent ne répond qu'une fois sa fenêtre native refermée : ce bouton
    // reste donc désactivé pendant tout ce temps, et le dit, plutôt que de
    // laisser croire à un clic sans effet.
    const bouton = $("bouton-deverrouiller");
    const libelle = bouton.textContent;
    bouton.disabled = true;
    bouton.textContent = "Saisie dans la fenêtre de l'agent…";
    const aide = $("accueil-aide");
    aide.textContent =
      "L'agent affiche sa propre fenêtre. Votre mot de passe maître y est saisi " +
      "et ne quitte pas son processus : cette page ne le voit jamais.";
    aide.hidden = false;
    try {
      const issue = await appeler("demander_deverrouillage");
      if (issue === undefined) return;
      aide.textContent = issue.message;
      if (issue.unlocked) await rafraichirEtat();
    } finally {
      bouton.disabled = false;
      bouton.textContent = libelle;
    }
  });

  $("bouton-verrouiller").addEventListener("click", async () => {
    oublierLesSecrets();
    const fait = await appeler("verrouiller");
    if (fait === undefined) return;
    annoncer("Le coffre est refermé.");
    await rafraichirEtat();
  });

  $("bouton-parametres").addEventListener("click", ouvrirParametres);
  $("bouton-fermer-parametres").addEventListener("click", fermerParametres);
  $("bouton-exporter-coffre").addEventListener("click", exporterLeCoffre);

  $("bouton-ajouter-portefeuille").addEventListener("click", async () => {
    const cree = await appeler("ouvrir_ajout_portefeuille");
    if (cree === undefined) return;
    if (cree) annoncer("Portefeuille ajouté.");
    await rafraichirPortefeuilles();
  });

  $("bouton-nouvelle").addEventListener("click", () => ouvrirFormulaire(null));
  $("bouton-annuler").addEventListener("click", fermerFormulaire);
  $("formulaire").addEventListener("submit", enregistrer);
  $("bouton-generer").addEventListener("click", tirerUnMotDePasse);

  $("f-voir").addEventListener("click", () => {
    const champ = $("f-mot-de-passe");
    const masque = champ.type === "password";
    champ.type = masque ? "text" : "password";
    $("f-voir").textContent = masque ? "Masquer" : "Afficher";
  });

  $("onglet-aleatoire").addEventListener("click", () => choisirGenerateur(false));
  $("onglet-phrase").addEventListener("click", () => choisirGenerateur(true));

  $("g-longueur").addEventListener("input", (e) => {
    $("g-longueur-valeur").textContent = e.target.value;
  });
  $("g-mots").addEventListener("input", (e) => {
    $("g-mots-valeur").textContent = e.target.value;
  });

  let minuteurRecherche = null;
  $("recherche").addEventListener("input", () => {
    // La frappe n'entraîne pas un appel par caractère : la liste se recalcule
    // une fois la frappe posée.
    clearTimeout(minuteurRecherche);
    minuteurRecherche = setTimeout(rafraichirListe, 90);
  });

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      if (!$("voile-parametres").hidden) {
        fermerParametres();
      } else if (!$("voile").hidden) {
        fermerFormulaire();
      } else if (etat.selection) {
        fermerDetail();
      }
      return;
    }
    if (e.key === "l" && e.ctrlKey && !$("coffre").hidden) {
      // Ctrl+L : refermer le coffre sans quitter le clavier.
      e.preventDefault();
      $("bouton-verrouiller").click();
      return;
    }
    if (e.key === "f" && e.ctrlKey && !$("coffre").hidden) {
      e.preventDefault();
      $("recherche").focus();
      $("recherche").select();
    }
  });
}

function choisirGenerateur(phrase) {
  $("onglet-phrase").classList.toggle("actif", phrase);
  $("onglet-aleatoire").classList.toggle("actif", !phrase);
  $("reglages-phrase").hidden = !phrase;
  $("reglages-aleatoire").hidden = phrase;
  $("bouton-generer").textContent = phrase
    ? "Tirer une phrase de passe"
    : "Tirer un mot de passe";
}

/**
 * Le coffre peut se refermer sans que personne n'ait rien demandé ici :
 * inactivité, verrouillage de la station, mise en veille, ou un
 * verrouillage manuel depuis un terminal (docs/design.md §7.3). L'agent
 * l'annonce, et la page efface immédiatement ce qu'elle affichait.
 */
async function ecouterLAgent() {
  await listen("sidvault:agent", ({ payload }) => {
    if (payload.kind === "etat" && payload.screen === "unlocked") {
      rafraichirEtat();
      return;
    }
    if (payload.kind === "etat" || payload.kind === "perdu") {
      oublierLesSecrets();
      fermerDetail();
      fermerFormulaire();
      rafraichirEtat();
      return;
    }
    // « joignable » : le moniteur vient de retrouver l'agent, mais il ne
    // connaît pas son état. C'est `etat_agent` qui le dit.
    rafraichirEtat();
  });
}

cabler();
ecouterLAgent();
rafraichirEtat();
