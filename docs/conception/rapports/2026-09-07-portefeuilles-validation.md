# Validation BIP-39 des phrases de portefeuille — rapport de jalon

**Date :** 2026-09-07
**Spec :** `docs/conception/specs/2026-09-07-portefeuilles-validation-design.md`
**Plan :** `docs/conception/plans/2026-09-07-portefeuilles-validation.md`
**Branche :** `portefeuilles-validation`

Ce que le jalon livre est décrit par la spec : la somme de contrôle BIP-39 sur
`WalletSeed::parse`, les longueurs 15/18/21 mots acceptées, trois refus
distincts au lieu d'un seul, un contournement explicite pour les graines qui
échouent au contrôle par construction, et `verify-wallet-seed` — une
commande et un bouton qui disent si une phrase correspond à celle enregistrée
sans jamais l'afficher. Ce document consigne ce qui n'est pas dans le code :
ce qui a été renvoyé au jalon suivant, les simplifications assumées, les
écarts constatés en cours de route, et deux points qui restent non vérifiés.

## Ce qui a été renvoyé au jalon suivant

- **Les métadonnées typées d'un portefeuille** — réseau, chemin de dérivation,
  passphrase BIP-39 (le « 25ᵉ mot »), xpub — restent hors sujet. Elles touchent
  le format d'entrée lui-même et méritent leur propre spec, pas un ajout au
  passage.
- **Modifier ou remplacer une graine déjà enregistrée**, ou en attacher une à
  un portefeuille créé sans elle. Rendre l'enregistrement plus facile avant de
  l'avoir rendu plus sûr aurait facilité l'enregistrement d'une graine fausse
  — c'est l'ordre inverse de celui qui a été choisi pour ces deux jalons.
- **La promotion des portefeuilles en section à part entière** dans
  `sidvault-ui`. Le bouton « Vérifier… » prend simplement place à côté de
  « Révéler la phrase… », dans le panneau où la liste vit déjà.

À ces trois renvois s'ajoute une dizaine de constats plus mineurs, tous sans
effet sur un comportement observable et réservés à la relecture d'ensemble du
dépôt plutôt qu'à une correction isolée :

- Dans le noyau (`crates/sidvault-core/src/wallet_seed/mod.rs`) : la liste des
  2048 mots BIP-39 est balayée deux fois par mot saisi (une fois pour vérifier
  qu'il y appartient, une fois pour retrouver son indice) ; la fonction qui
  vérifie la somme de contrôle déborderait au décalage si sa précondition
  était violée, sans qu'aucune assertion ne le rende lisible aujourd'hui ; et
  le commentaire de sécurité décrivant ce que la comparaison peut fuir avait,
  à un moment, affirmé plus large que ce que le code tenait réellement — resserré
  en cours de jalon, voir plus bas.
- Côté tests : quelques longueurs de phrase intermédiaires (16, 17, 19, 20,
  22 mots) ne sont couvertes que par leurs voisines aux bords ; et un scénario
  de bout en bout recopie un assistant de test au lieu de le paramétrer, avec
  une assertion un peu plus faible que celle qu'il copie.
- Côté fenêtres natives : un message de sortie de test ne nomme pas, entre
  deux vérifications jumelles, laquelle a échoué ; un lien de documentation
  pointe vers un élément qui n'est pas public, sans effet puisque la
  documentation du dépôt n'est pas construite en intégration continue.

## Les simplifications assumées

- **La construction du tampon comparé fuit un peu au temps, et c'est accepté.**
  La comparaison elle-même se fait à temps constant, sur une forme fixe de
  deux octets par mot (l'indice de chaque mot dans la liste BIP-39) plutôt que
  sur le texte joint — dont la longueur, elle, varie avec le choix des mots et
  aurait fui une vraie statistique du contenu. Mais construire cette forme
  fixe balaie la liste des 2048 mots et s'arrête au mot trouvé : le temps de
  cette construction dépend donc de la position des mots **déjà enregistrés**
  dans la liste. Ce canal résiduel est accepté plutôt que fermé, pour les
  raisons écrites en commentaire à côté de la fonction dans
  `crates/sidvault-core/src/wallet_seed/mod.rs` : son amplitude tient en
  quelques microsecondes sur au plus 2048 comparaisons de chaînes ; rien ne
  peut le déclencher ni le chronométrer sans une pression de bouton humaine à
  chaque mesure ; et surtout, l'atteindre suppose d'avoir déjà ouvert le
  coffre — or quiconque peut l'ouvrir peut tout aussi bien lancer
  `reveal-wallet-seed` et lire la phrase directement.
- **La contrainte « tout octet dérivé de la phrase vit dans un `Zeroizing` »
  souffre trois exceptions, assumées.** Le plan la pose en contrainte globale ;
  la vérification de la somme de contrôle
  (`crates/sidvault-core/src/wallet_seed/mod.rs`) ne la tient pas partout.
  L'entropie reconstruite, elle, vit bien dans un `Zeroizing` — mais le tampon
  de bloc interne de `sha2` en conserve une copie que ce code ne possède pas,
  et les deux variables de pile `queue` et `attendu`, qui portent les bits de
  contrôle, sont de simples `u8`. Le motif de cette acceptation n'est pas
  l'inaccessibilité — `sha2` 0.10 expose une fonctionnalité `zeroize`, et
  `zeroize` est déjà dépendance de l'espace de travail : la fermer serait un
  changement de dépendance, pas un obstacle. Le motif est la portée du fait :
  ce qui subsiste tient en 4 à 8 bits redérivables depuis l'entropie, et
  quiconque lit cette mémoire lit déjà la clé du coffre. Ce serait donc un
  changement de dépendance pour un gain nul, à décider hors d'un jalon dont ce
  n'est pas l'objet.
- **`verify-wallet-seed` n'est délibérément pas scriptable.** Le verdict
  s'affiche à l'écran ; il n'entre jamais dans le code de sortie du processus.
  Un code de sortie qui porterait « ça correspond / ça ne correspond pas »
  ferait de cette commande un oracle qu'un script local pourrait interroger en
  boucle pour deviner une phrase mot par mot. Les codes de sortie ne disent
  donc que si la comparaison a **pu** avoir lieu, jamais son résultat.
- **Le fichier des graines reste hors de la rotation des sauvegardes.** Ce
  choix, déjà documenté dans `crates/sidvault-cli/src/paths.rs`, est reconduit
  tel quel : disséminer une graine dans un historique de sauvegardes que
  personne n'audite serait un risque de plus, pas une protection.

## Écarts par rapport à la spec

- **`--sans-controle` s'applique à `add-wallet` et à `reveal-wallet-seed`, pas
  seulement à `add-wallet`.** L'écran de révélation d'une phrase a lui aussi
  une saisie de graine — on peut y attacher une phrase à un portefeuille qui
  n'en a pas encore — et les deux commandes enregistrent la graine saisie par
  la même fonction. Restreindre l'indicateur à `add-wallet` aurait laissé le
  second chemin sans échappatoire pour les mêmes graines Electrum que le
  premier.
- **Le message de refus par somme de contrôle nomme la case à cocher, il ne la
  pointe plus.** La spec prévoyait une case « sous le champ » de saisie et un
  message renvoyant vers elle en disant « ci-dessous » ; dans les deux écrans
  où elle existe, la case se trouve au-dessus de l'étiquette de statut. Une
  direction aurait été fausse dès aujourd'hui, et redeviendrait fausse au
  prochain déplacement d'un contrôle ; nommer la case reste vrai quelle que
  soit la disposition de l'écran.

## Ce qui a changé de comportement

- **Une phrase dont la somme de contrôle échoue est désormais refusée par
  défaut**, alors qu'elle était acceptée sans réserve auparavant. C'est
  l'objet même du jalon : un mot recopié de travers mais présent dans la
  liste — `quiz` tapé `quick`, par exemple — ne passe plus.
- **Les longueurs 15, 18 et 21 mots sont désormais acceptées**, alors
  qu'elles étaient refusées par prudence. La somme de contrôle rend cette
  prudence inutile : ces trois longueurs sont légitimes au sens de la norme.
- **Aucune graine déjà enregistrée n'est affectée par ce changement.** Relire
  une graine depuis le fichier ne repasse jamais par la validation qui vient
  de se durcir ; ce qui était enregistré hier reste lisible aujourd'hui, y
  compris une phrase que la saisie refuserait désormais.

## Ce qui reste non vérifié

- **Le bouton « Vérifier… » de la page `sidvault-ui` n'a pas été vu à l'œil.**
  Voir la liste des portefeuilles dans l'interface suppose d'ouvrir le vrai
  coffre de l'utilisateur avec son mot de passe maître, ce qui n'a pas été
  fait — à dessein. Le bouton a été vérifié autrement : par une relecture
  syntaxique du script (`crates/sidvault-ui/ui/app.js`), par comparaison avec
  le bouton voisin « Révéler la phrase… » dont il reprend l'agencement, et par
  un test (`crates/sidvault-ui/src/commands.rs`) qui épingle la sémantique du
  booléen rendu — les deux verdicts restent indiscernables, seul un échec de
  comparaison se distingue. Ce test n'appelle jamais
  `ouvrir_verification_portefeuille` : il exerce `lancer` sur un
  sous-processus quelconque. Que la commande passe bien `verify-wallet-seed`
  et `--fenetre` au binaire n'est donc épinglé par rien.
- **Deux étapes de la fonction de comparaison n'ont aucune preuve de cycle
  rouge-vert.** Le code de `WalletSeedStore::verifie` a été écrit avant qu'on
  ait pu constater l'échec du test censé le couvrir. Sa réussite finale est
  attestée par la suite complète ; sa preuve d'échec initial, elle, n'existe
  pas, et fabriquer un échec après coup pour la produire aurait été plus
  trompeur que de le dire franchement.
