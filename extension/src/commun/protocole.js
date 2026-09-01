/*
 * Vocabulaire du canal extension ↔ `sidvault-proxy`.
 *
 * Ce fichier ne parle **pas** le protocole du named pipe. Le pipe transporte du
 * CBOR préfixé de sa longueur (docs/design.md §5.3) ; le native messaging de
 * Chrome transporte du JSON préfixé de sa longueur, et c'est une contrainte du
 * navigateur, pas un choix. Le relais fait la traduction entre les deux, et
 * c'est lui — pas l'extension — qui envoie le `Hello` du pipe, tient
 * l'identifiant de corrélation CBOR et relaie les événements poussés.
 *
 * **Ce que l'extension n'enverra jamais, quelle que soit l'évolution de ce
 * fichier** : le mot de passe maître, les octets du fichier-clé, la clé de
 * récupération, une graine TOTP, un domaine enregistrable pré-calculé. Les
 * quatre premiers parce que sa classe de confiance est `Browser`
 * (docs/design.md §5.2 point 3, §7.1).
 *
 * Le cinquième demande une phrase de plus, parce que sa justification a changé
 * sans que la règle bouge. **Il n'existe aucune Public Suffix List dans
 * SidVault, ni ici ni dans l'agent, et il n'en existera pas** : docs/design.md
 * §6.2 point 1 a été amendé et prescrit désormais l'égalité exacte de l'hôte,
 * précisément parce qu'une liste de suffixes embarquée serait figée au jour de la
 * compilation dans un produit qui s'interdit tout appel réseau, et qu'une liste
 * périmée se trompe silencieusement du côté permissif. Rien n'attend donc un
 * domaine enregistrable, de personne.
 *
 * Ce qui reste vrai, et qui est la vraie raison : ce canal transporte des
 * **faits** que le navigateur rapporte — l'origine d'un onglet, celle d'un cadre
 * — et jamais une **conclusion** calculée par le composant le moins fiable du
 * système. Un domaine dérivé, un verdict de correspondance, un « j'ai déjà
 * vérifié » : aucun n'a de champ où s'écrire, et n'en aura pas. La décision
 * appartient à l'agent, qui recalcule tout (docs/design.md §6.1, §7.1).
 */

/** Version de la couche JSON décrite ci-dessus. Indépendante de `PROTOCOL_VERSION` du pipe. */
export const VERSION_PONT = 1;

/**
 * Nom d'hôte de native messaging du relais.
 *
 * C'est le nom que devra porter le manifeste d'hôte déposé par l'installeur,
 * dans `HKCU\Software\Google\Chrome\NativeMessagingHosts\` et son équivalent
 * Edge (docs/extension.md §3). Tant qu'il n'existe pas, toute tentative de
 * connexion échoue — bruyamment, jamais en silence.
 */
export const HOTE_NATIF = "ch.sidvault.proxy";

/**
 * Requêtes que l'extension sait formuler.
 *
 * Sept existent côté agent et sont ouvertes à la classe `Browser`
 * (`crates/sidvault-proto/src/policy.rs`) : `Status`, `ListEntries`,
 * `RequestUnlockWindow`, `TotpCode`, `CreateEntry`, `UpdateEntry`, et
 * **`FillCredential`**, qui est même réservé à `Browser` et refusé aux deux
 * autres classes.
 *
 * **`TotpCode` porte désormais les deux mêmes origines que `FillCredential`.**
 * Le message reste ouvert aux trois classes — il faut bien qu'un remplissage
 * obtienne un code — mais l'agent lui applique, pour la classe `Browser` et pour
 * elle seule, le verdict d'origine qu'il applique au mot de passe
 * (docs/design.md §6.2 point 6). Un code à usage unique est le second facteur :
 * c'est lui, et non la graine, qui sert à se connecter, et une extension qui
 * l'enverrait sans origine se ferait refuser.
 *
 * Une seule **n'existe pas** et reste marquée dans `COUTURE_A_VALIDER` :
 * `OpenDesktopWindow`. Elle est ici parce que l'extension ne peut pas ouvrir
 * une fenêtre de bureau autrement, pas parce qu'elle est acquise.
 */
export const REQUETES = Object.freeze({
  statut: "Status",
  listerEntrees: "ListEntries",
  fenetreDeverrouillage: "RequestUnlockWindow",
  codeTotp: "TotpCode",
  creerEntree: "CreateEntry",
  majEntree: "UpdateEntry",
  remplirIdentifiant: "FillCredential",
  fenetreBureau: "OpenDesktopWindow",
});

/**
 * ────────────────────────── COUTURE ──────────────────────────
 *
 * Message que cette extension émet et que l'agent ne connaît pas. Le nommer ici
 * est une **proposition** faite à la tâche qui écrira le relais et à celle qui
 * tient `sidvault-proto`, pas un contrat déjà signé.
 *
 * `OpenDesktopWindow` : l'extension ne peut pas lancer un processus. Faire
 * apparaître la fenêtre de bureau exige donc de le demander à l'agent, sur le
 * modèle exact de `RequestUnlockWindow` — un message sans charge utile, qui ne
 * porte aucun secret dans aucun sens, et que l'agent reste libre d'ignorer.
 * `docs/j2b-spec.md` §16 point 8 pose déjà la question de généraliser
 * `RequestUnlockWindow` en une demande à motif ; si c'est la voie retenue, ce
 * message-ci disparaît au profit d'un motif.
 *
 * Jusque-là il échoue contre un vrai relais, et le dit.
 *
 * **`FillCredential` n'en fait plus partie.** Il existe désormais :
 * `sidvault_proto::message::FillArgs { origin, id }`, réservé à la classe
 * `Browser` par `policy.rs`, servi par `sidvault_agent::actor` et arbitré par
 * `sidvault_agent::origin`. Les noms de champs employés ici sont les siens, et
 * docs/extension.md §3 recense ce qui reste à accorder.
 * ─────────────────────────────────────────────────────────────
 */
export const COUTURE_A_VALIDER = Object.freeze([REQUETES.fenetreBureau]);

/**
 * Sujets que le service worker adresse aux **cadres** d'une page.
 *
 * Aucun ne porte de secret, et ce n'est pas une promesse verbale : ces quatre
 * sujets sont les seuls que `../arriere-plan/vers-la-page.js` sait construire, et
 * il est le seul chemin vers `chrome.tabs.sendMessage`. Un mot de passe ne peut
 * donc pas partir vers une page, ni vers un cadre nommé, ni vers tous.
 *
 * Le secret circule dans l'autre sens : un cadre autorisé **le réclame**
 * (`SUJETS_DE_CADRE.autoriser` lui dit qu'il peut le faire), et il lui parvient
 * comme réponse à sa propre demande — donc à lui seul, Chrome ne routant une
 * réponse que vers l'expéditeur.
 *
 * `proposition` suit exactement la même logique, pour la même raison. C'est le
 * réveil de l'invite d'enregistrement sur la page qui suit une connexion, et son
 * gabarit **n'a aucun champ du tout** : il ne dit que « une proposition attend
 * dans cet onglet ». Ce qu'elle contient — l'origine de la saisie, le nom
 * d'utilisateur — ne part qu'en **réponse** à la réclamation du cadre de premier
 * niveau, et le mot de passe ne part jamais nulle part.
 */
export const SUJETS_DE_CADRE = Object.freeze({
  sonder: "sonder",
  diagnostic: "diagnostic",
  autoriser: "autoriserRemplissage",
  proposition: "propositionEnAttente",
});

/** Sujet par lequel un cadre autorisé réclame le secret qu'il va poser. */
export const SUJET_RECLAMATION = "reclamerSecret";

/**
 * Sujets de la bulle de remplissage rapide — l'icône ancrée à un champ de
 * connexion reconnu, qui évite d'ouvrir la fenêtre de l'extension pour
 * l'action la plus fréquente.
 *
 * **Ne réinvente aucun mécanisme.** `remplir` ne fait que déclencher la
 * même chaîne d'autorisation que le popup utilise déjà
 * (`service.js::autoriserPuisRemplir`) — diffusée à tous les cadres de
 * l'onglet, reçue par celui qui a réellement la capacité, réclamée par
 * `SUJET_RECLAMATION` exactement comme avant. Le seul ajout est ce
 * déclencheur-ci ; le chemin du secret ne change pas d'un octet.
 *
 * `candidats` et `deverrouiller` ne portent jamais de secret : le premier
 * rend un état et des métadonnées d'entrée (identique à ce que `ListEntries`
 * rend déjà à cette classe), le second ne fait que réveiller la fenêtre de
 * déverrouillage de l'agent, en Win32 pur, comme le fait déjà
 * `RequestUnlockWindow` depuis le popup.
 *
 * Trois sujets plutôt qu'un seul, pour la même raison que
 * `SUJETS_DE_PROPOSITION` : trois moments distincts (savoir quoi proposer,
 * déverrouiller si besoin, remplir sur choix), trois messages.
 */
export const SUJETS_DE_REMPLISSAGE_RAPIDE = Object.freeze({
  candidats: "candidatsRemplissageRapide",
  deverrouiller: "deverrouillerDepuisPage",
  remplir: "remplirDepuisPage",
});

/**
 * Sujets par lesquels un script de contenu parle de la proposition
 * d'enregistrement (docs/design.md §6.5).
 *
 * **Pourquoi ils existent tous les six, plutôt qu'un seul.** La saisie doit être
 * confiée au service worker **pendant** l'événement de soumission, parce que la
 * page ne sera plus là un tour de boucle plus tard : c'est `capturer`, et c'est
 * la correction du défaut qui faisait disparaître l'invite dès que la connexion
 * menait à une autre page. Le reste découle de cette contrainte :
 *
 *  - `confirmer` et `retirer` tranchent une soumission « molle », dont on ne sait
 *    qu'après un délai si elle en était une. La saisie est confiée d'emblée,
 *    marquée provisoire, puis promue ou reprise ;
 *  - `reclamer` est la façon dont le cadre de premier niveau obtient de quoi
 *    afficher l'invite — en réponse à sa propre demande, jamais par un envoi ;
 *  - `enregistrer` est le clic, et le **seul** chemin vers une écriture ;
 *  - `abandonner` est le refus de l'utilisateur, qui doit effacer sur-le-champ ce
 *    que le service worker retient.
 *
 * Aucun de ces messages ne fait sortir de secret du service worker : `reclamer`
 * rend une origine et un nom d'utilisateur, `enregistrer` rend un compte rendu.
 * Le mot de passe saisi entre par `capturer` et ne ressort que vers l'agent.
 */
export const SUJETS_DE_PROPOSITION = Object.freeze({
  capturer: "capturerSaisie",
  confirmer: "confirmerSaisie",
  retirer: "retirerSaisie",
  reclamer: "reclamerProposition",
  enregistrer: "enregistrerProposition",
  abandonner: "abandonnerProposition",
});

/**
 * Ce qu'une autorisation permet de réclamer — et rien d'autre.
 *
 * Le genre est fixé par le service worker au moment où il autorise, jamais par
 * le cadre au moment où il réclame : un cadre qui demande un code TOTP alors
 * qu'un identifiant a été autorisé est refusé.
 */
export const GENRES = Object.freeze({
  identifiant: "identifiant",
  codeUnique: "code-unique",
});

/** États du coffre, tels que `VaultState` les nomme sur le fil. */
export const ETATS = Object.freeze({
  aucunCoffre: "NoVault",
  verrouille: "Locked",
  verrouilleSession: "SessionLocked",
  deverrouille: "Unlocked",
});

/** Libellés français des états. */
const LIBELLES_ETAT = Object.freeze({
  NoVault: "aucun coffre sur cette machine",
  Locked: "coffre verrouillé",
  SessionLocked: "coffre verrouillé (session)",
  Unlocked: "coffre déverrouillé",
});

/** Libellé français d'un état, ou un aveu d'ignorance plutôt qu'une invention. */
export function libelleEtat(etat) {
  return LIBELLES_ETAT[etat] ?? "état inconnu";
}

/**
 * Codes d'échec propres au pont, distincts des `ErrorKind` de l'agent.
 *
 * Aucun de ces codes ne porte de donnée : ils se traduisent en français par
 * `texteEchec` ci-dessous, et rien de ce que l'agent ou la page a envoyé n'entre
 * dans le texte produit. C'est la règle qui interdit qu'un secret finisse dans
 * un message d'erreur.
 */
export const ECHECS = Object.freeze({
  relaisAbsent: "relais-absent",
  relaisMuet: "relais-muet",
  relaisInterrompu: "relais-interrompu",
  reponseIllisible: "reponse-illisible",
  messageInconnu: "message-inconnu",
  origineNonRemplissable: "origine-non-remplissable",
  cadreTiers: "cadre-tiers",
  ongletSansPage: "onglet-sans-page",
  aucunChamp: "aucun-champ",
  entreeInconnue: "entree-inconnue",
  remplissageNonConfirme: "remplissage-non-confirme",
});

const TEXTES_ECHEC = Object.freeze({
  "relais-absent":
    "Le relais sidvault-proxy n'est pas installé. Sans lui, l'extension ne peut joindre l'agent : rien n'est rempli, et rien n'est deviné.",
  "relais-muet": "Le relais sidvault-proxy n'a pas répondu dans le délai imparti.",
  "relais-interrompu": "La connexion au relais sidvault-proxy s'est interrompue.",
  "reponse-illisible": "Le relais a répondu quelque chose que cette extension ne sait pas lire.",
  "message-inconnu": "L'agent ne connaît pas encore cette demande.",
  "origine-non-remplissable": "Cette page n'est pas une origine sur laquelle SidVault accepte de remplir.",
  "cadre-tiers": "Le formulaire se trouve dans un cadre d'origine tierce. SidVault refuse d'y remplir.",
  "onglet-sans-page": "Aucune page joignable dans cet onglet.",
  "aucun-champ": "Aucun champ d'identifiant ni de mot de passe trouvé sur cette page.",
  "entree-inconnue": "Cette entrée n'existe pas ou plus.",
  // Le cadre autorisé a bien réclamé et reçu de quoi remplir, puis n'a pas rendu
  // compte. Le service worker ne sait donc pas si le formulaire a été rempli, et
  // ce texte ne prétend pas le savoir : il dit ce qui est établi, et renvoie
  // l'utilisateur à ce qu'il voit sur sa page.
  "remplissage-non-confirme":
    "SidVault a livré de quoi remplir au cadre autorisé, mais la page n'a pas confirmé le remplissage. Regardez le formulaire avant de recommencer.",

  // Codes émis par le relais lui-même (`crates/sidvault-proxy/`). Sans eux, ces
  // pannes tombaient sur la phrase générique de `texteEchec`, qui dit
  // seulement « pour une raison que cette extension ne sait pas nommer » — or
  // chacune de celles-ci a une cause précise et une action précise, et « le
  // relais est là mais l'agent ne tourne pas » ne se répare pas comme
  // « l'extension n'est pas autorisée ».
  "agent-absent":
    "L'agent SidVault ne tourne pas. Lancez-le depuis l'icône de la barre système, ou ouvrez une fenêtre SidVault : rien n'est rempli tant qu'il n'écoute pas.",
  "agent-refuse":
    "L'agent a refusé le relais : son empreinte ne figure pas au manifeste. Cela arrive après une recompilation — redémarrez l'agent pour qu'il rebalaie son répertoire.",
  "appelant-refuse":
    "Le relais a refusé cet appel : l'identifiant de cette extension n'est pas dans la liste d'autorisation du manifeste d'hôte natif. Relancez le script d'installation avec l'identifiant lu dans chrome://extensions.",
  "pont-incompatible":
    "Le relais et cette extension ne parlent pas la même version du pont. Réinstallez les deux ensemble.",
  "reponse-trop-grande":
    "La réponse dépassait la taille maximale d'un message et a été refusée plutôt que lue.",
});

/** Libellés français des `ErrorKind` de l'agent (`crates/sidvault-proto/src/response.rs`). */
const TEXTES_AGENT = Object.freeze({
  ProtocolVersionMismatch: "Version de protocole incompatible : redémarrez l'agent SidVault.",
  MalformedFrame: "Trame malformée.",
  ClientNotAllowed: "L'agent refuse cette opération à une extension de navigateur.",
  InvalidCredentials: "Identifiants refusés.",
  NoVault: "Aucun coffre n'existe sur cette machine.",
  VaultLocked: "Le coffre est verrouillé.",
  EntryNotFound: "Entrée introuvable.",
  InvalidGeneratorParams: "Paramètres de génération invalides.",
  Internal: "Erreur interne de l'agent.",
});

/**
 * Texte français d'un code d'échec.
 *
 * Rend un texte pour tout code, connu ou non, et **n'incorpore jamais le code
 * inconnu lui-même** dans la phrase : un code peut venir d'une réponse, et une
 * réponse n'a pas à finir affichée telle quelle.
 */
export function texteEchec(code) {
  return (
    TEXTES_ECHEC[code] ??
    TEXTES_AGENT[code] ??
    "L'opération a échoué pour une raison que cette extension ne sait pas nommer."
  );
}

/**
 * Texte d'un échec survenu **en réponse à `FillCredential`**.
 *
 * Deux erreurs de l'agent y veulent dire autre chose que d'habitude, et les
 * rendre par leur texte général mentirait à l'utilisateur.
 *
 * `ClientNotAllowed` couvre les **six** raisons de refus d'origine de
 * `sidvault_agent::origin::FillRefusal` — origine illisible, origine non HTTPS,
 * entrée sans URL exploitable, origine différente, cadre d'origine tierce,
 * origine de premier niveau non déclarée — regroupées à dessein pour qu'une page
 * hostile ne cartographie pas la règle par essais successifs. Seul le journal
 * local de l'agent les distingue. L'extension ne peut donc pas dire laquelle
 * s'applique, et ce texte ne le prétend pas : il nomme la cause la plus probable
 * en disant que c'est une probabilité.
 *
 * `EntryNotFound` couvre trois cas côté agent : identifiant inconnu, entrée
 * illisible, et **entrée sans mot de passe** — ce dernier étant le plus probable
 * quand l'entrée vient d'être vue dans la liste.
 */
export function texteEchecRemplissage(code) {
  if (code === "ClientNotAllowed") {
    return (
      "SidVault a refusé ce remplissage. L'agent ne dit pas laquelle de ses règles " +
      "d'origine a joué — c'est délibéré, pour qu'une page ne puisse pas les " +
      "cartographier par essais. La cause la plus probable est que l'origine de " +
      "cette page ne correspond pas exactement à celle enregistrée dans l'entrée."
    );
  }
  if (code === "EntryNotFound") {
    return "Cette entrée n'existe plus, ou ne porte pas de mot de passe à remplir.";
  }
  return texteEchec(code);
}
