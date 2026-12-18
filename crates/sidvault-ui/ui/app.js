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

import { avatar, habiller, icone } from "./icones.js";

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
  item.className = "ligne-entree";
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

  const texte = document.createElement("div");
  texte.className = "entree-texte";
  texte.append(titre, sous);
  bouton.append(avatar(entree.title || entree.username), texte);
  bouton.addEventListener("click", () => ouvrirDetail(entree.id));
  const copies = [construireCopieIdentifiant(entree), construireCopieRapide(entree)].filter(Boolean);
  item.append(bouton, ...copies);
  return item;
}

/**
 * Bouton de copie du mot de passe, à même la ligne — pour l'action la plus
 * fréquente sans passer par le volet de détail. Réutilise la commande
 * `copier` déjà servie par l'agent : aucune capacité nouvelle, seulement un
 * chemin plus court vers une capacité qui existe déjà.
 */
function construireCopieRapide(entree) {
  const bouton = document.createElement("button");
  bouton.type = "button";
  bouton.className = "copie-rapide";
  bouton.append(icone("cle"));
  bouton.title = "Copier le mot de passe";
  bouton.setAttribute("aria-label", `Copier le mot de passe de « ${entree.title} »`);
  bouton.addEventListener("click", async () => {
    const recu = await appeler("copier", { id: entree.id, champ: "password" });
    if (recu === undefined) return;
    if (recu === null) {
      annoncer("Cette entrée ne porte pas de mot de passe.", "");
      return;
    }
    annoncer(recu.message);
    confirmerCopieSurBouton(bouton);
  });
  return bouton;
}

/**
 * Bouton de copie de l'identifiant, symétrique à celui du mot de passe.
 * N'appelle pas `copier` : l'identifiant n'est pas un secret gardé par
 * l'agent, il est déjà dans `entree.username` (`ListEntries` le rend en
 * clair) — `copier_identifiant` ne fait que le déposer dans le
 * presse-papiers. Absent quand l'entrée n'a pas d'identifiant : un bouton
 * qui copierait une chaîne vide n'aurait rien à offrir.
 */
function construireCopieIdentifiant(entree) {
  if (!entree.username) return null;
  const bouton = document.createElement("button");
  bouton.type = "button";
  bouton.className = "copie-rapide";
  bouton.append(icone("utilisateur"));
  bouton.title = "Copier l'identifiant";
  bouton.setAttribute("aria-label", `Copier l'identifiant de « ${entree.title} »`);
  bouton.addEventListener("click", async () => {
    const recu = await appeler("copier_identifiant", { texte: entree.username });
    if (recu === undefined) return;
    annoncer(recu.message);
    confirmerCopieSurBouton(bouton);
  });
  return bouton;
}

/**
 * Confirmation brève sur un bouton de copie : le message passager dit déjà
 * le détail (quoi, et dans combien de temps c'est effacé). Le bouton montre
 * une coche à la place de son contenu, à l'endroit où le regard est déjà,
 * puis reprend son contenu d'origine, icône comprise.
 */
function confirmerCopieSurBouton(bouton) {
  if (bouton.classList.contains("copie-faite")) return;
  const auRepos = [...bouton.childNodes];
  bouton.classList.add("copie-faite");
  bouton.replaceChildren(icone("verifie"));
  setTimeout(() => {
    bouton.classList.remove("copie-faite");
    bouton.replaceChildren(...auRepos);
  }, 1500);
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
  chapeau.append(avatar(entree.title || entree.username, true), titre);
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
  habiller(reveler, "oeil", "Révéler");
  reveler.addEventListener("click", async () => {
    if (etat.secretsAffiches[champ] !== null) {
      // Deuxième clic : on remasque, et la valeur quitte le document.
      etat.secretsAffiches[champ] = null;
      valeur.textContent = MASQUE;
      valeur.classList.add("secret-masque");
      habiller(reveler, "oeil", "Révéler");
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
    habiller(reveler, "oeil-barre", "Masquer");
  });

  const copier = document.createElement("button");
  copier.type = "button";
  copier.className = "secondaire";
  habiller(copier, "copie", "Copier");
  copier.addEventListener("click", async () => {
    // Le secret ne passe pas par cette page : la commande reçoit un
    // identifiant, et c'est l'arrière-plan qui le demande à l'agent puis le
    // dépose dans le presse-papiers avec ses marqueurs d'exclusion
    // (docs/design.md §7.4).
    const recu = await appeler("copier", { id, champ });
    if (recu !== undefined && recu !== null) {
      annoncer(recu.message);
      confirmerCopieSurBouton(copier);
    }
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
  habiller(modifier, "crayon", "Modifier");
  modifier.addEventListener("click", () => ouvrirFormulaire(entree));

  const supprimer = document.createElement("button");
  supprimer.type = "button";
  supprimer.className = "danger-discret espace";
  habiller(supprimer, "corbeille", "Supprimer");
  supprimer.addEventListener("click", async () => {
    // Confirmation en deux temps, dans la page : une suppression est
    // irréversible et ne doit pas partir sur un clic distrait.
    if (!etat.suppressionArmee) {
      etat.suppressionArmee = true;
      habiller(supprimer, "corbeille", "Confirmer la suppression");
      return;
    }
    const fait = await appeler("supprimer_entree", { id: entree.id });
    etat.suppressionArmee = false;
    habiller(supprimer, "corbeille", "Supprimer");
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
    habiller(bouton, "oeil", "Révéler");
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
  habiller($("f-voir"), "oeil", "Afficher");
  $("f-note").value = "";
  $("f-conserve").hidden = !etat.modeEdition;
  $("f-conserve-note").hidden = !etat.modeEdition;
  mettreAJourForce();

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
  mettreAJourForce();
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

/**
 * Estimation grossière de la force d'un mot de passe, en bits d'entropie —
 * une heuristique locale, pas une bibliothèque tierce (aucune dépendance
 * dans cette page, voir l'en-tête du fichier). Elle mesure une taille
 * d'espace de recherche, pas la présence d'un mot du dictionnaire : un
 * « Password1! » sonnera plus fort qu'il ne l'est vraiment. C'est un ordre
 * de grandeur affiché pendant la saisie, pas un audit.
 */
function calculerForce(motDePasse) {
  if (!motDePasse) return { score: 0, libelle: "" };

  let bassin = 0;
  if (/[a-z]/.test(motDePasse)) bassin += 26;
  if (/[A-Z]/.test(motDePasse)) bassin += 26;
  if (/[0-9]/.test(motDePasse)) bassin += 10;
  if (/[^a-zA-Z0-9]/.test(motDePasse)) bassin += 33;

  let bits = motDePasse.length * Math.log2(Math.max(bassin, 2));
  // Un caractère répété trois fois ou plus, ou une suite alphabétique/numérique
  // de trois caractères, réduit l'espace de recherche réel bien plus que ce
  // que la formule ci-dessus ne peut le voir.
  if (/(.)\1{2,}/.test(motDePasse)) bits -= 12;
  if (contientUneSuite(motDePasse)) bits -= 12;
  bits = Math.max(0, bits);

  const SEUILS = [28, 36, 60, 80];
  const score = SEUILS.filter((seuil) => bits >= seuil).length;
  return { score, libelle: LIBELLES_FORCE[score] };
}

const LIBELLES_FORCE = ["très faible", "faible", "correct", "fort", "très fort"];

/** Trois caractères consécutifs d'une suite alphabétique ou numérique, dans un sens ou l'autre. */
function contientUneSuite(texte) {
  const SUITE = "abcdefghijklmnopqrstuvwxyz0123456789";
  const SUITE_INVERSE = [...SUITE].reverse().join("");
  const bas = texte.toLowerCase();
  for (let i = 0; i < bas.length - 2; i++) {
    const trio = bas.slice(i, i + 3);
    if (SUITE.includes(trio) || SUITE_INVERSE.includes(trio)) return true;
  }
  return false;
}

/** Met à jour la barre de force sous le champ de mot de passe du formulaire. */
function mettreAJourForce() {
  const conteneur = $("f-force");
  const barre = $("f-force-barre");
  const libelle = $("f-force-libelle");
  if (!conteneur || !barre || !libelle) return;

  const valeur = $("f-mot-de-passe").value;
  if (!valeur) {
    conteneur.hidden = true;
    return;
  }
  const { score, libelle: texte } = calculerForce(valeur);
  barre.dataset.niveau = String(score);
  libelle.textContent = texte;
  conteneur.hidden = false;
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
  mettreAJourForce();
}

/* ------------------------------------------------------------------ *
 * Paramètres
 * ------------------------------------------------------------------ */

/* ------------------------------------------------------------------ *
 * Sauvegardes
 *
 * La page ne fait que lister et transmettre un nom de fichier. La
 * confirmation est une boîte de dialogue native posée par l'arrière-plan
 * (`restaurer_sauvegarde`, commands.rs) : un script de cette page ne peut
 * pas la valider à la place de l'utilisateur.
 * ------------------------------------------------------------------ */

/** « 20261201T101500Z » (UTC) en date et heure locales. */
function dateDeSauvegarde(horodatage) {
  const m = /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/.exec(horodatage);
  if (!m) return horodatage;
  const date = new Date(Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]));
  return date.toLocaleString("fr-FR", { dateStyle: "long", timeStyle: "short" });
}

/** Une ligne de la liste des conflits, avec ses deux issues. */
function ligneConflit(conflit) {
  const item = document.createElement("li");
  item.className = "sauvegarde conflit";
  item.append(icone("dossier", 18));

  const texte = document.createElement("div");
  texte.className = "sauvegarde-texte";
  const date = document.createElement("div");
  date.className = "sauvegarde-date";
  date.textContent = `En attente depuis le ${dateDeSauvegarde(conflit.horodatage)}`;
  const detail = document.createElement("div");
  detail.className = "sauvegarde-detail";
  detail.textContent =
    conflit.generation === null
      ? "Fichier illisible : il ne peut pas être appliqué"
      : `Génération ${conflit.generation}`;
  texte.append(date, detail);

  const garder = document.createElement("button");
  garder.type = "button";
  garder.className = "discret";
  habiller(garder, "verifie", "Garder l'actuel");
  garder.addEventListener("click", () => resoudreConflit(conflit.nom_fichier, false, garder));

  item.append(texte, garder);
  if (conflit.generation !== null) {
    const appliquer = document.createElement("button");
    appliquer.type = "button";
    appliquer.className = "secondaire";
    habiller(appliquer, "actualiser", "Appliquer…");
    appliquer.addEventListener("click", () => resoudreConflit(conflit.nom_fichier, true, appliquer));
    item.append(appliquer);
  }
  return item;
}

async function resoudreConflit(nom, appliquer, bouton) {
  bouton.disabled = true;
  const issue = await appeler("resoudre_conflit", { nom, appliquer });
  bouton.disabled = false;
  if (issue === undefined) return;
  annoncer(issue.message, issue.restauree || !appliquer ? "succes" : "", 9000);
  if (issue.restauree) {
    $("voile-sauvegardes").hidden = true;
    oublierLesSecrets();
    fermerParametres();
    await rafraichirEtat();
    return;
  }
  await ouvrirSauvegardes();
}

/** Prévient une fois par ouverture de la fenêtre qu'un conflit attend. */
async function signalerLesConflits() {
  if (signalerLesConflits.fait) return;
  signalerLesConflits.fait = true;
  const conflits = await appeler("lister_conflits");
  if (conflits && conflits.length > 0) {
    annoncer(
      "Des changements n'ont pas pu être écrits dans le coffre et attendent une décision : " +
        "Paramètres, puis « Restaurer une sauvegarde… ».",
      "",
      15000,
    );
  }
}

async function ouvrirSauvegardes() {
  $("voile-sauvegardes").hidden = false;
  const conflits = await appeler("lister_conflits");
  const listeConflits = $("liste-conflits");
  listeConflits.replaceChildren();
  $("bloc-conflits").hidden = !conflits || conflits.length === 0;
  for (const conflit of conflits ?? []) listeConflits.append(ligneConflit(conflit));

  $("sauvegardes-attente").hidden = false;
  $("sauvegardes-vide").hidden = true;
  const liste = $("liste-sauvegardes");
  liste.replaceChildren();

  const sauvegardes = await appeler("lister_sauvegardes");
  $("sauvegardes-attente").hidden = true;
  if (sauvegardes === undefined) return;
  $("sauvegardes-vide").hidden = sauvegardes.length > 0;

  sauvegardes.forEach((sauvegarde, rang) => {
    const item = document.createElement("li");
    item.className = "sauvegarde";
    item.append(icone("horloge", 18));

    const texte = document.createElement("div");
    texte.className = "sauvegarde-texte";
    const date = document.createElement("div");
    date.className = "sauvegarde-date";
    date.textContent = dateDeSauvegarde(sauvegarde.horodatage);
    if (rang === 0) {
      const jeton = document.createElement("span");
      jeton.className = "jeton";
      jeton.textContent = "La plus récente";
      date.append(jeton);
    }
    const detail = document.createElement("div");
    detail.className = "sauvegarde-detail";
    const kio = Math.max(1, Math.ceil(sauvegarde.taille_octets / 1024));
    detail.textContent = `Génération ${sauvegarde.generation} · ${kio} Kio`;
    texte.append(date, detail);

    const bouton = document.createElement("button");
    bouton.type = "button";
    bouton.className = "secondaire";
    habiller(bouton, "actualiser", "Restaurer…");
    bouton.addEventListener("click", () => restaurerSauvegarde(sauvegarde.nom_fichier, bouton));

    item.append(texte, bouton);
    liste.append(item);
  });
}

async function restaurerSauvegarde(nom, bouton) {
  bouton.disabled = true;
  const issue = await appeler("restaurer_sauvegarde", { nom });
  bouton.disabled = false;
  if (issue === undefined) return;
  if (!issue.restauree) {
    annoncer(issue.message, "");
    return;
  }
  annoncer(issue.message, "succes", 12000);
  $("voile-sauvegardes").hidden = true;
  oublierLesSecrets();
  fermerParametres();
  await rafraichirEtat();
}

function fermerSauvegardes() {
  $("voile-sauvegardes").hidden = true;
  $("liste-sauvegardes").replaceChildren();
}

/**
 * Lance un changement de facteur dans les fenêtres natives de sidvault.exe.
 * La page n'en voit rien d'autre que l'issue : aboutie ou non.
 */
async function changerFacteur(facteur, succes) {
  const fait = await appeler("changer_facteur", { facteur });
  if (fait === undefined) return;
  annoncer(fait ? succes : "Rien n'a été modifié.", fait ? "succes" : "", 9000);
  oublierLesSecrets();
  fermerParametres();
  await rafraichirEtat();
}

async function ouvrirParametres() {
  $("voile-parametres").hidden = false;
  await rafraichirHello();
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
  // Le diagnostic n'est jamais relancé tout seul à l'ouverture — voir
  // `lancerDiagnostic` — donc une réouverture ultérieure doit repartir sans
  // un résultat d'un coffre potentiellement différent.
  $("liste-diagnostic").textContent = "";
  $("liste-diagnostic").hidden = true;
}

async function rafraichirHello() {
  const bouton = $("bouton-hello");
  bouton.hidden = true;
  const actif = await appeler("etat_hello");
  if (actif === undefined) return;
  $("hello-etat").textContent = actif ? "Activé sur cette machine." : "Désactivé.";
  habiller(bouton, "empreinte", actif ? "Désactiver Windows Hello" : "Activer Windows Hello…");
  bouton.dataset.actif = actif ? "1" : "";
  bouton.hidden = false;
}

async function basculerHello() {
  const bouton = $("bouton-hello");
  const activer = !bouton.dataset.actif;
  bouton.disabled = true;
  if (activer) {
    $("hello-etat").textContent = "Confirmez dans la fenêtre Windows Hello…";
  }
  const fait = await appeler("basculer_hello", { activer });
  bouton.disabled = false;
  if (fait !== undefined) {
    annoncer(activer ? "Windows Hello est activé." : "Windows Hello est désactivé.");
  }
  await rafraichirHello();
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
    habiller(boutonReveler, "oeil", "Révéler la phrase…");
    boutonReveler.addEventListener("click", async () => {
      const ouverte = await appeler("ouvrir_revelation_portefeuille", {
        id: portefeuille.id,
      });
      // `undefined` : l'appel a échoué et `traiterErreur` l'a déjà dit.
      if (ouverte === undefined) return;
      // `false` : le sous-processus s'est terminé sur un code non nul. On ne
      // sait pas lequel — le plus courant est l'annulation de l'écran
      // d'ouverture (mot de passe maître), mais un vrai échec (fenêtre non
      // créée, écriture d'une graine nouvellement saisie qui échoue) est
      // aussi possible : le message ne prétend donc pas savoir laquelle, ni
      // que la fenêtre ne s'est jamais ouverte.
      if (!ouverte) {
        annoncer("La fenêtre de révélation ne s'est pas ouverte, ou s'est refermée sans avoir abouti.", "echec");
      }
    });
    const boutonVerifier = document.createElement("button");
    boutonVerifier.type = "button";
    boutonVerifier.className = "discret";
    habiller(boutonVerifier, "verifie", "Vérifier…");
    boutonVerifier.addEventListener("click", async () => {
      const ouverte = await appeler("ouvrir_verification_portefeuille", {
        id: portefeuille.id,
      });
      // `undefined` : l'appel a échoué et `traiterErreur` l'a déjà dit.
      if (ouverte === undefined) return;
      // `false` : le sous-processus s'est terminé sur un code non nul. Ce
      // n'est **pas** « la phrase était fausse » — cette page n'apprend
      // jamais le verdict, qui reste dans la fenêtre native. C'est aussi
      // l'issue normale d'une fermeture sans avoir pressé « Vérifier »
      // (mauvais portefeuille, sauvegarde papier pas sous la main) ou d'une
      // entrée sans graine enregistrée : le message reste donc muet sur la
      // cause comme sur le verdict.
      if (!ouverte) {
        annoncer(
          "La fenêtre de vérification s'est refermée sans qu'aucune comparaison ait eu lieu.",
          "echec",
        );
      }
    });
    const boutonRemplacer = document.createElement("button");
    boutonRemplacer.type = "button";
    boutonRemplacer.className = "discret";
    habiller(boutonRemplacer, "crayon", "Remplacer la phrase…");
    boutonRemplacer.addEventListener("click", async () => {
      const abouti = await appeler("ouvrir_remplacement_portefeuille", {
        id: portefeuille.id,
      });
      // `undefined` : l'appel a échoué et `traiterErreur` l'a déjà dit.
      if (abouti === undefined) return;
      // Comme pour la révélation, `false` ne dit pas pourquoi : annulation,
      // historique plein ou échec d'écriture. Dans tous les cas, l'ancienne
      // phrase n'a pas été touchée.
      if (abouti) {
        annoncer("Phrase remplacée. L'ancienne est gardée dans l'historique du portefeuille.", "succes");
      } else {
        annoncer("Le remplacement n'a pas abouti : la phrase enregistrée n'a pas changé.", "echec");
      }
    });
    item.append(libelle, boutonReveler, boutonVerifier, boutonRemplacer);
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

async function reparerConnexionNavigateur() {
  const resultat = await appeler("reparer_hote_natif");
  if (resultat === undefined) return;
  // Une écriture peut réussir pour un navigateur et échouer pour l'autre :
  // taire la seconde ferait chercher la panne du mauvais côté.
  const restants =
    resultat.echecs.length > 0 ? ` Non corrigé — ${resultat.echecs.join(" ; ")}.` : "";
  annoncer(
    `Registre corrigé pour ${resultat.corriges.join(" et ")}.${restants} Fermez ` +
      "complètement le navigateur puis rouvrez-le pour qu'il relise sa liste " +
      "d'hôtes natifs.",
  );
}

/**
 * Déclare l'extension dont l'identifiant est saisi.
 *
 * Relance le diagnostic après un succès plutôt que de s'en tenir à la phrase
 * rendue : c'est le geste que l'utilisateur ferait pour vérifier, et il n'y a
 * alors qu'une seule source de vérité sur l'état de l'installation.
 */
async function declarerLExtension() {
  const champ = $("champ-identifiant-extension");
  const identifiant = champ.value.trim();
  if (identifiant === "") {
    annoncer("Collez d'abord l'identifiant lu dans chrome://extensions.", "echec");
    return;
  }
  const texte = await appeler("declarer_extension", { identifiant });
  if (texte === undefined) return;
  annoncer(texte);
  champ.value = "";
  await lancerDiagnostic();
}

/**
 * Lance le diagnostic et affiche chaque constat — manifeste, registre par
 * navigateur, agent — dans l'ordre où `diagnostiquer` les rend. Ne pose
 * jamais de question à l'utilisateur : c'est une lecture seule, jamais une
 * réparation ; le bouton « Réparer la connexion navigateur » juste en
 * dessous reste le seul chemin vers une écriture.
 */
async function lancerDiagnostic() {
  const bouton = $("bouton-diagnostiquer");
  const auRepos = [...bouton.childNodes];
  bouton.disabled = true;
  habiller(bouton, "horloge", "Diagnostic en cours…");

  const constats = await appeler("diagnostiquer");

  bouton.disabled = false;
  bouton.replaceChildren(...auRepos);
  if (constats === undefined) return;

  const liste = $("liste-diagnostic");
  liste.textContent = "";
  liste.hidden = false;

  for (const constat of constats) {
    const item = document.createElement("li");
    item.className = `constat-diagnostic ${constat.ok ? "ok" : "echec"}`;

    const puce = document.createElement("span");
    puce.className = "puce";
    puce.setAttribute("aria-hidden", "true");

    const texte = document.createElement("div");
    texte.className = "texte";
    const libelleConstat = document.createElement("span");
    libelleConstat.className = "libelle";
    libelleConstat.textContent = constat.libelle;
    const detail = document.createElement("span");
    detail.className = "detail";
    detail.textContent = constat.detail;
    texte.append(libelleConstat, detail);

    item.append(puce, texte);
    liste.append(item);
  }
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

/**
 * Flèches haut/bas pour parcourir la liste des entrées, sans quitter le
 * clavier. Portée volontairement étroite : seulement depuis le champ de
 * recherche ou une entrée déjà focalisée, pour ne jamais capter une flèche
 * tapée ailleurs (un champ de texte du formulaire, par exemple). Entrée et
 * Espace ouvrent déjà le détail nativement, sur ce même bouton — rien à
 * coder pour ça.
 *
 * Rend `true` si la touche a été traitée (le reste du gestionnaire de
 * `keydown` ne doit alors pas s'en mêler).
 */
function naviguerListeAuClavier(e) {
  if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return false;

  const actif = document.activeElement;
  const depuisRecherche = actif === $("recherche");
  const depuisEntree = Boolean(actif?.classList?.contains("entree"));
  if (!depuisRecherche && !depuisEntree) return false;

  const entrees = [...document.querySelectorAll("#liste .entree")];
  if (entrees.length === 0) return true;

  if (depuisRecherche) {
    if (e.key !== "ArrowDown") return false;
    e.preventDefault();
    entrees[0].focus();
    return true;
  }

  const index = entrees.indexOf(actif);
  const suivant = e.key === "ArrowDown" ? index + 1 : index - 1;
  if (suivant < 0 || suivant >= entrees.length) return true;
  e.preventDefault();
  entrees[suivant].focus();
  return true;
}

/**
 * Pose une icône devant le libellé des boutons écrits dans `index.html`. Le
 * libellé reste celui du balisage : seule l'icône s'ajoute.
 */
function habillerLesBoutonsFixes() {
  const icones = {
    "bouton-deverrouiller": "cadenas",
    "bouton-reverifier": "actualiser",
    "bouton-nouvelle": "plus",
    "bouton-parametres": "reglages",
    "bouton-verrouiller": "cadenas",
    "f-voir": "oeil",
    "bouton-generer": "de",
    "bouton-exporter-coffre": "telecharger",
    "bouton-ajouter-portefeuille": "portefeuille",
    "bouton-diagnostiquer": "navigateur",
    "bouton-reparer-hote-natif": "actualiser",
    "bouton-declarer-extension": "navigateur",
    "bouton-sauvegardes": "horloge",
    "bouton-changer-mot-de-passe": "cle",
    "bouton-renouveler-kit": "bouclier",
    "bouton-sauvegardes-accueil": "horloge",
  };
  for (const [id, nom] of Object.entries(icones)) {
    const bouton = $(id);
    if (bouton) habiller(bouton, nom, bouton.textContent.trim());
  }
  const recherche = document.querySelector(".champ-recherche");
  if (recherche) recherche.prepend(icone("recherche"));
  const accueil = $("detail-accueil");
  if (accueil) accueil.prepend(icone("bouclier", 40));
}

function cabler() {
  $("bouton-reverifier").addEventListener("click", rafraichirEtat);

  $("bouton-deverrouiller").addEventListener("click", async () => {
    // L'agent ne répond qu'une fois sa fenêtre native refermée : ce bouton
    // reste donc désactivé pendant tout ce temps, et le dit, plutôt que de
    // laisser croire à un clic sans effet.
    const bouton = $("bouton-deverrouiller");
    const auRepos = [...bouton.childNodes];
    bouton.disabled = true;
    habiller(bouton, "horloge", "Saisie dans la fenêtre de l'agent…");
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
      bouton.replaceChildren(...auRepos);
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
  $("bouton-sauvegardes").addEventListener("click", ouvrirSauvegardes);
  $("bouton-changer-mot-de-passe").addEventListener("click", () =>
    changerFacteur("mot-de-passe", "Mot de passe maître changé."),
  );
  $("bouton-renouveler-kit").addEventListener("click", () =>
    changerFacteur("cle-de-recuperation", "Clé de récupération remplacée. Détruisez l'ancienne feuille."),
  );
  $("bouton-sauvegardes-accueil").addEventListener("click", ouvrirSauvegardes);
  $("bouton-fermer-sauvegardes").addEventListener("click", fermerSauvegardes);
  $("bouton-exporter-coffre").addEventListener("click", exporterLeCoffre);
  $("bouton-hello").addEventListener("click", basculerHello);
  $("bouton-diagnostiquer").addEventListener("click", lancerDiagnostic);
  $("bouton-reparer-hote-natif").addEventListener(
    "click",
    reparerConnexionNavigateur,
  );
  $("bouton-declarer-extension").addEventListener("click", declarerLExtension);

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

  $("f-mot-de-passe").addEventListener("input", mettreAJourForce);

  $("f-voir").addEventListener("click", () => {
    const champ = $("f-mot-de-passe");
    const masque = champ.type === "password";
    champ.type = masque ? "text" : "password";
    habiller($("f-voir"), masque ? "oeil-barre" : "oeil", masque ? "Masquer" : "Afficher");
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
    if (naviguerListeAuClavier(e)) return;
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
  habiller($("bouton-generer"), "de", phrase ? "Tirer une phrase de passe" : "Tirer un mot de passe");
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

habillerLesBoutonsFixes();
cabler();
ecouterLAgent();
rafraichirEtat();
signalerLesConflits();
