/*
 * Générateur de mot de passe **local**, sans aller-retour vers l'agent.
 *
 * Script classique, chargé avant `contenu.js` dans le même monde isolé — même
 * organisation que `modele-champs.js`, pour la même raison : un script de
 * contenu ne peut pas être un module ES.
 *
 * # Pourquoi ici, et pas demandé à l'agent
 *
 * `sidvault-proxy` (le relais) n'accepte qu'une liste fermée de six messages
 * vers l'agent et refuse explicitement de renvoyer une réponse `Generated` à
 * l'extension — un choix délibéré et testé
 * (`crates/sidvault-proxy/src/pont.rs`, `un_secret_genere_ne_finit_jamais_dans_une_trame`) :
 * un mot de passe fraîchement tiré est un secret, et ce chemin n'a jamais été
 * prévu pour en faire transiter un vers le navigateur. Plutôt que d'élargir
 * cette frontière, ce fichier tire le mot de passe **ici**, avec
 * `crypto.getRandomValues()` — cryptographiquement sûr, standard, et qui ne
 * nécessite ni l'agent ni même que le coffre existe déjà.
 *
 * L'algorithme reproduit celui de `sidvault-core::generator::password` (mêmes
 * alphabets, même garantie d'un caractère par classe activée, même mélange de
 * Fisher-Yates) pour que ce que cette page propose ait la même qualité que ce
 * que la CLI ou la fenêtre de bureau tirent — seule la source d'aléa diffère,
 * parce que cette page n'a pas accès à celle de `sidvault-core`.
 */

globalThis.SidVaultGenerateurMotDePasse = (function () {
  "use strict";

  const MINUSCULES = "abcdefghijklmnopqrstuvwxyz";
  const MAJUSCULES = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
  const CHIFFRES = "0123456789";
  const SYMBOLES = "!#$%&()*+,-./:;<=>?@[]^_{|}~";
  const AMBIGUS = "0O1lI|";

  /** Longueur par défaut — identique à celle de `sidvault-core`. */
  const LONGUEUR_DEFAUT = 20;

  /**
   * Longueur maximale acceptée — celle de
   * `sidvault-core::generator::password::LONGUEUR_MAX`, et pour la même raison :
   * au-delà, une longueur n'est plus une exigence de site mais une erreur de
   * saisie ou un appelant qui dérape, et tirer un million de caractères pour le
   * poser dans un champ n'a d'autre effet que de bloquer la page. Reproduite ici
   * parce que ce fichier revendique de reproduire ce générateur : diverger sur
   * ce qu'il **refuse** est une divergence comme une autre.
   */
  const LONGUEUR_MAX = 1024;

  /**
   * Entier uniforme dans `[0, borne)`, par rejet plutôt que par un simple
   * modulo : un modulo sur un tirage 32 bits biaiserait légèrement les petites
   * valeurs quand `borne` ne divise pas 2^32, ce qui n'a pas sa place dans un
   * générateur de mots de passe. Même construction que
   * `sidvault-core::rng::random_below`, reproduite ici faute de pouvoir
   * dépendre de code Rust dans une page de navigateur.
   */
  function entierSous(borne) {
    if (!(borne > 0)) return 0;
    const plafond = Math.floor(0x1_0000_0000 / borne) * borne;
    const tampon = new Uint32Array(1);
    let tirage;
    do {
      crypto.getRandomValues(tampon);
      tirage = tampon[0];
    } while (tirage >= plafond);
    return tirage % borne;
  }

  /** Alphabets des classes activées, après exclusion éventuelle des caractères ambigus. */
  function classesActives(options) {
    return [
      [options.minuscules !== false, MINUSCULES],
      [options.majuscules !== false, MAJUSCULES],
      [options.chiffres !== false, CHIFFRES],
      [options.symboles !== false, SYMBOLES],
    ]
      .filter(([actif]) => actif)
      .map(([, alphabet]) =>
        options.exclureAmbigus
          ? [...alphabet].filter((c) => !AMBIGUS.includes(c))
          : [...alphabet],
      )
      .filter((classe) => classe.length > 0);
  }

  /**
   * Tire un mot de passe respectant les options données.
   *
   * @param {{longueur?: number, minuscules?: boolean, majuscules?: boolean,
   *          chiffres?: boolean, symboles?: boolean, exclureAmbigus?: boolean}} [options]
   * @returns {string | null} `null` si les options ne décrivent rien de tirable
   *   (aucune classe active, longueur plus courte que le nombre de classes, ou
   *   longueur au-delà de `LONGUEUR_MAX`).
   */
  function generer(options = {}) {
    const longueur =
      Number.isInteger(options.longueur) && options.longueur > 0
        ? options.longueur
        : LONGUEUR_DEFAUT;
    const groupes = classesActives(options);
    if (groupes.length === 0 || longueur < groupes.length || longueur > LONGUEUR_MAX) return null;

    const complet = groupes.flat();
    // Un caractère garanti par classe activée, pour satisfaire les règles des
    // sites — puis complété jusqu'à la longueur demandée.
    const sortie = groupes.map((classe) => classe[entierSous(classe.length)]);
    while (sortie.length < longueur) {
      sortie.push(complet[entierSous(complet.length)]);
    }
    // Mélange de Fisher-Yates : sans lui, les premières positions
    // trahiraient l'ordre des classes.
    for (let i = sortie.length - 1; i > 0; i -= 1) {
      const j = entierSous(i + 1);
      [sortie[i], sortie[j]] = [sortie[j], sortie[i]];
    }
    return sortie.join("");
  }

  return { generer, LONGUEUR_DEFAUT, LONGUEUR_MAX };
})();
