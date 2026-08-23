/*
 * Transport de démonstration : un faux agent, en mémoire, pour développer et
 * tester l'extension avant que `sidvault-proxy` existe.
 *
 * **Ce n'est pas un bouchon silencieux.** Il ne s'active que sur un clic
 * explicite dans la fenêtre de l'extension, ne survit pas au redémarrage du
 * service worker, et la fenêtre porte un bandeau tant qu'il est actif. Le
 * transport réel n'y retombe jamais tout seul : quand le relais manque,
 * l'extension le dit (`transport.js`).
 *
 * Ce qu'il ne contient pas, et ne contiendra jamais : un mot de passe maître, un
 * fichier-clé, une clé de récupération, une graine TOTP. Il n'en a pas besoin
 * pour jouer son rôle, et le seul fait de les y écrire donnerait l'exemple
 * inverse de celui que tient tout le reste de cette extension.
 *
 * Ce qu'il imite de l'agent réel, à la lettre plutôt qu'à l'esprit — les
 * comportements ci-dessous ont été relus contre `crates/sidvault-agent/src/actor.rs`
 * et `crates/sidvault-agent/src/origin.rs` après leur écriture :
 *
 *  - `FillCredential` ne répond que si l'origine déclarée correspond
 *    **exactement** à celle d'une URL de l'entrée. C'est la défense
 *    anti-hameçonnage, et elle vit dans l'agent : l'imiter ici permet de
 *    vérifier que l'extension se comporte correctement quand elle se fait
 *    refuser ;
 *  - `TotpCode` subit **le même contrôle, par le même code** (`refusDOrigine`),
 *    depuis que docs/design.md §6.2 point 6 est implémenté côté agent. Un faux
 *    agent qui rendrait un code sans regarder l'origine laisserait passer, en
 *    test, une extension qui oublie de la déclarer ;
 *  - un refus d'origine rend `ClientNotAllowed`, **la même erreur pour les
 *    quatre raisons de refus**, comme l'agent le fait à dessein pour qu'une page
 *    hostile ne cartographie pas la règle par essais successifs. Le faux agent
 *    ne se permet donc pas d'être plus bavard que le vrai ;
 *  - la réponse servie est `Secret { field, value, username }`, la forme de
 *    `sidvault_proto::response::RevealedSecret`, et non une variante inventée
 *    pour l'occasion ;
 *  - `ListEntries` **filtre par origine, comme l'agent réel** — fait
 *    (`crates/sidvault-agent/src/actor.rs::handle_list_entries`,
 *    `docs/extension.md` §12). `ListArgs.origin` vide : tout le coffre,
 *    `origin_match` toujours absent, exactement le comportement livré
 *    jusqu'ici. `origin` déclaré : seules les entrées exactes et voisines,
 *    chacune étiquetée en conséquence — via `correspondExactement` et
 *    `estVoisine` (`../commun/origine.js`), les mêmes fonctions que la fenêtre
 *    utilise pour son propre tri d'affichage, ce qui évite d'écrire ici une
 *    troisième version de la même règle ;
 *  - `RevealSecret` n'est **pas** implémenté : la classe `Browser` ne l'a pas.
 */

import { ECHECS, ETATS, REQUETES } from "../commun/protocole.js";
import { correspondExactement, estVoisine } from "../commun/origine.js";

/** Entrées inventées. Aucune ne correspond à un compte réel. */
function coffreInitial() {
  return [
    {
      id: "11111111111111111111111111111111",
      kind: "Login",
      title: "Démonstration — compte principal",
      username: "camille.dupont@exemple.fr",
      urls: ["https://demo.sidvault.invalid/connexion"],
      folder: "Démonstration",
      tags: [],
      created_at: 1_700_000_000_000,
      updated_at: 1_700_000_000_000,
      has_totp: true,
      _motDePasse: "correct-cheval-batterie-agrafe",
    },
    {
      id: "22222222222222222222222222222222",
      kind: "Login",
      title: "Démonstration — second compte",
      username: "admin",
      urls: ["https://demo.sidvault.invalid"],
      folder: "Démonstration",
      tags: [],
      created_at: 1_700_000_000_000,
      updated_at: 1_700_000_000_000,
      has_totp: false,
      _motDePasse: "second-compte-de-demonstration",
    },
    {
      // Sous-domaine : sert à exercer le panier « voisines ».
      id: "33333333333333333333333333333333",
      kind: "Login",
      title: "Démonstration — sous-domaine",
      username: "camille.dupont@exemple.fr",
      urls: ["https://guichet.demo.sidvault.invalid/entrer"],
      folder: "Démonstration",
      tags: [],
      created_at: 1_700_000_000_000,
      updated_at: 1_700_000_000_000,
      has_totp: false,
      _motDePasse: "entree-de-sous-domaine",
    },
  ];
}

/** Origine canonique d'une URL, ou `null`. */
function origineDe(url) {
  try {
    return new URL(url).origin;
  } catch {
    return null;
  }
}

/**
 * Le verdict d'origine, **une seule fois pour les deux messages qui le
 * subissent** — `FillCredential` et `TotpCode`.
 *
 * C'est la forme qu'a l'agent : `sidvault_agent::origin::verdict` est appelé par
 * `handle_fill_credential` et par `handle_totp`, et il n'existe pas de second
 * comparateur, plus permissif, réservé au code à usage unique. Écrire ici deux
 * copies du même contrôle serait le meilleur moyen de les laisser diverger.
 *
 * @returns {null | {ok: false, error: string}} `null` si l'origine est acceptée.
 */
function refusDOrigine(args, entree) {
  const cadre = origineDe(String(args.origin ?? ""));

  /*
   * Règle 7 de `sidvault_agent::origin` : rien n'est servi dans une iframe
   * d'origine tierce. Elle porte sur le **contexte de la demande** et précède
   * donc la comparaison au coffre — une iframe `demo.sidvault.invalid` incrustée
   * dans une page tierce est refusée même si son origine correspond parfaitement
   * à l'entrée.
   *
   * Et une origine de premier niveau **absente est refusée**, jamais supposée
   * égale à celle du cadre : la supposer offrirait un contournement gratuit
   * consistant à omettre le champ.
   */
  const sommetBrut = typeof args.top_origin === "string" ? args.top_origin : "";
  if (sommetBrut.length === 0) return { ok: false, error: "ClientNotAllowed" };
  const sommet = origineDe(sommetBrut);
  if (sommet === null || cadre === null || sommet !== cadre) {
    return { ok: false, error: "ClientNotAllowed" };
  }

  // **La défense anti-hameçonnage, imitée telle qu'elle vit dans l'agent :
  // correspondance exacte de l'origine, ou rien.** Le refus est
  // `ClientNotAllowed`, indistinguable des autres raisons de refus.
  const exacte = entree.urls.some((u) => origineDe(u) === cadre);
  if (!exacte) return { ok: false, error: "ClientNotAllowed" };

  return null;
}

/**
 * Crée un faux agent.
 *
 * @param {{etat?: string, delai?: number}} options
 */
export function creerTransportFactice(options = {}) {
  let etat = options.etat ?? ETATS.verrouille;
  const delai = options.delai ?? 0;
  let entrees = coffreInitial();
  let prochainId = 4;
  const abonnes = new Set();

  function diffuser() {
    for (const abonne of abonnes) {
      try {
        abonne({ event: "StateChanged", state: etat });
      } catch {
        /* sans conséquence */
      }
    }
  }

  function metadonnees(e) {
    const { _motDePasse, ...reste } = e;
    void _motDePasse;
    return reste;
  }

  function traiter(requete) {
    const args = requete.args ?? {};

    switch (requete.kind) {
      case REQUETES.statut:
        return {
          ok: true,
          kind: "Status",
          state: etat,
          vault_present: true,
          manifest_mode: "Development",
          protocol_version: 1,
        };

      case REQUETES.fenetreDeverrouillage:
        // L'agent ferait apparaître sa fenêtre native ; le faux agent simule un
        // utilisateur qui la remplit correctement.
        if (etat === ETATS.deverrouille) return { ok: true, kind: "Unlocked" };
        setTimeout(() => {
          etat = ETATS.deverrouille;
          diffuser();
        }, 400);
        return { ok: true, kind: "Ok" };

      case REQUETES.listerEntrees: {
        if (etat !== ETATS.deverrouille) return { ok: false, error: "VaultLocked" };
        const toutes = entrees.map(metadonnees);
        const origine = typeof args.origin === "string" ? args.origin : "";

        // Chaîne vide : non déclarée — le comportement livré jusqu'ici, tout
        // le coffre, aucun `origin_match`. C'est le même choix que l'agent
        // réel : une chaîne absente ou vide n'est jamais « aucune
        // restriction ».
        if (origine.length === 0) {
          return { ok: true, kind: "Entries", entries: toutes };
        }

        // Origine déclarée : seules les entrées exactes et voisines, chacune
        // étiquetée — jamais les deux à la fois, l'exacte l'emporte, comme
        // `classerEntrees` le fait déjà pour l'affichage.
        const filtrees = [];
        for (const entree of toutes) {
          const urls = Array.isArray(entree.urls) ? entree.urls : [];
          if (urls.some((u) => correspondExactement(origine, u))) {
            filtrees.push({ ...entree, origin_match: "Exact" });
          } else if (urls.some((u) => estVoisine(origine, u))) {
            filtrees.push({ ...entree, origin_match: "Neighbor" });
          }
        }
        return { ok: true, kind: "Entries", entries: filtrees };
      }

      case REQUETES.remplirIdentifiant: {
        if (etat !== ETATS.deverrouille) return { ok: false, error: "VaultLocked" };
        const entree = entrees.find((e) => e.id === args.id);
        // L'agent distingue « entrée inconnue » de « mauvaise origine », parce
        // que `ListEntries` a déjà livré les titres et les URLs à cette classe :
        // ce qui reste caché est le seul fait qui compte.
        if (!entree) return { ok: false, error: "EntryNotFound" };

        const refus = refusDOrigine(args, entree);
        if (refus !== null) return refus;

        if (typeof entree._motDePasse !== "string" || entree._motDePasse.length === 0) {
          return { ok: false, error: "EntryNotFound" };
        }

        return {
          ok: true,
          kind: "Secret",
          field: "Password",
          value: entree._motDePasse,
          username: entree.username ?? null,
        };
      }

      case REQUETES.codeTotp: {
        if (etat !== ETATS.deverrouille) return { ok: false, error: "VaultLocked" };
        const entree = entrees.find((e) => e.id === args.id);
        if (!entree) return { ok: false, error: "EntryNotFound" };

        /*
         * **Le même verdict d'origine que le remplissage, appelé au même
         * endroit de la séquence** (docs/design.md §6.2 point 6).
         *
         * Ce n'était pas le cas, et ce n'était pas non plus le cas dans l'agent :
         * `TotpCode` ne portait qu'un identifiant d'entrée. Or c'est le code, et
         * non la graine, qui sert à se connecter — un faux agent qui rendrait un
         * code sans vérifier l'origine laisserait passer, en test, une extension
         * qui oublie de la déclarer, et le défaut ne se verrait qu'une fois
         * l'agent réel en face.
         *
         * Il vient **avant** la lecture du générateur, comme dans l'agent : un
         * refus d'origine n'a alors rien touché du corps secret de l'entrée.
         */
        const refus = refusDOrigine(args, entree);
        if (refus !== null) return refus;

        if (!entree.has_totp) return { ok: false, error: "EntryNotFound" };
        // Aucune cryptographie : un nombre qui change avec l'horloge, pour que
        // l'enchaînement soit visible. Un vrai TOTP est calculé par l'agent.
        const pas = Math.floor(Date.now() / 30_000);
        return {
          ok: true,
          kind: "Totp",
          code: String((pas * 7919) % 1_000_000).padStart(6, "0"),
          seconds_remaining: 30 - Math.floor((Date.now() % 30_000) / 1000),
        };
      }

      /*
       * `CreateEntry` et `UpdateEntry` partagent `EntryDraft`, et l'agent en fait
       * un **remplacement complet** de l'entrée, corps secret compris
       * (`sidvault_agent::actor::handle_upsert`). Le faux agent se comporte donc
       * de la même façon, y compris dans ce que cela détruit : c'est ainsi qu'un
       * appel destructeur venu de l'extension se verrait ici, en test, plutôt
       * qu'une fois sur le coffre de quelqu'un.
       */
      case REQUETES.creerEntree:
      case REQUETES.majEntree: {
        if (etat !== ETATS.deverrouille) return { ok: false, error: "VaultLocked" };
        const misAJour = requete.kind === REQUETES.majEntree;
        const secret = args.secret ?? {};

        let id;
        let creeLe = Date.now();
        if (misAJour) {
          const existante = entrees.find((e) => e.id === args.id);
          if (!existante) return { ok: false, error: "EntryNotFound" };
          id = existante.id;
          creeLe = existante.created_at;
        } else {
          id = String(prochainId).repeat(32).slice(0, 32);
          prochainId += 1;
        }

        const remplacante = {
          id,
          kind: args.kind ?? "Login",
          title: args.title ?? "Sans titre",
          username: args.username ?? null,
          urls: Array.isArray(args.urls) ? args.urls : [],
          folder: args.folder ?? null,
          tags: Array.isArray(args.tags) ? args.tags : [],
          created_at: creeLe,
          updated_at: Date.now(),
          // Reconstruit depuis le brouillon reçu, et de rien d'autre : une graine
          // absente du brouillon disparaît, exactement comme dans l'agent.
          has_totp: secret.totp !== null && secret.totp !== undefined,
          _motDePasse: typeof secret.password === "string" ? secret.password : "",
        };

        entrees = misAJour
          ? entrees.map((e) => (e.id === id ? remplacante : e))
          : [...entrees, remplacante];
        return { ok: true, kind: "EntrySaved", id };
      }

      case REQUETES.fenetreBureau:
        // L'agent ferait apparaître la fenêtre de bureau. Le faux acquiesce sans
        // rien ouvrir : rien à ouvrir hors d'un navigateur.
        return { ok: true, kind: "Ok" };

      default:
        return { ok: false, error: ECHECS.messageInconnu };
    }
  }

  return {
    nom: "factice",
    maquette: true,

    envoyer(requete) {
      const reponse = traiter(requete);
      if (delai === 0) return Promise.resolve(reponse);
      return new Promise((resoudre) => setTimeout(() => resoudre(reponse), delai));
    },

    surEvenement(rappel) {
      abonnes.add(rappel);
      return () => abonnes.delete(rappel);
    },

    fermer() {
      abonnes.clear();
    },
  };
}
