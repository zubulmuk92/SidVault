# Rapport : remplacer la phrase d'un portefeuille avec historique

Spécification : `docs/conception/specs/2026-12-18-portefeuilles-historique-design.md`,
validée telle quelle (borne de 10 anciennes phrases, pas de suppression).

## Ce qui est livré

- **Cœur** (`sidvault-core`, `wallet_seed`) : `WalletSeedStore::remplacer`
  empile l'ancienne phrase avec son horodatage ; `anciennes` les rend de la
  plus ancienne à la plus récente ; `MAX_ANCIENNES = 10`. Au-delà, l'erreur
  `HistoriqueGrainePlein` refuse le remplacement sans rien modifier.
  `remove` retire aussi l'historique.
- **Format** : un enregistrement jamais remplacé garde exactement l'ancien
  clair (liste CBOR de mots), donc reste lisible par une version antérieure.
  Un enregistrement avec historique passe au clair versionné
  `{ v: 2, courante, anciennes }`. Le premier octet CBOR (tableau ou table)
  distingue les deux formes ; une version inconnue est refusée.
- **Ligne de commande** :
  - `remplacer-graine <sélecteur>` au terminal, et `--fenetre` : écran
    d'ouverture, boîte native Oui/Non (« Non » par défaut) qui dit que
    l'ancienne phrase est gardée, puis l'écran de saisie de la révélation en
    mode remplacement ;
  - `reveal-wallet-seed --ancienne <rang>` (1 = la plus récemment remplacée),
    au terminal comme en fenêtre. Au terminal, la révélation de la phrase
    actuelle liste les dates des anciennes ;
  - `verify-wallet-seed` ne compare qu'à la phrase courante (inchangé, et
    testé).
- **Application** : bouton « Remplacer la phrase… » sur chaque portefeuille.
  La page n'apprend que l'issue ; fermer la fenêtre sans enregistrer rend
  « n'a pas abouti », jamais « remplacée ».

## Écart avec la spécification

Le sélecteur « phrase actuelle / ancienne du <date> » **dans** la fenêtre de
révélation n'est pas fait : il demandait un contrôle de liste Win32 de plus.
L'ancienne phrase s'ouvre à la place par `reveal-wallet-seed --fenetre
--ancienne <rang>`, et ses dates se lisent au terminal. L'application n'a pas
encore de bouton pour les anciennes phrases.

## Vérifié

- 7 tests unitaires du cœur (remplacement et rechargement, refus à 10 sans
  suppression, refus sans phrase, ancienne forme intacte, version inconnue,
  vérification sur la courante seule, retrait de l'historique).
- 1 test de bout en bout sur le vrai binaire (`tests/remplacer_graine.rs`) :
  remplacement, vérification, révélation de l'actuelle et de l'ancienne,
  rang hors limites refusé.
- `scripts/verifier.ps1` complet au push.

## Pas vérifié

Les fenêtres natives (boîte de confirmation, saisie en mode remplacement,
ancienne phrase) n'ont pas été vues à l'écran.
