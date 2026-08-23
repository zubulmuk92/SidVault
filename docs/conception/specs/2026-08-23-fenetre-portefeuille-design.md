# SidVault — Fenêtre native pour les portefeuilles crypto

**Date :** 2026-08-23
**Statut :** approuvé, prêt pour le plan d'implémentation
**Portée :** `sidvault-cli` (nouveau mode `--fenetre` sur `add-wallet`/`reveal-wallet-seed`, nouvelle fenêtre Win32/GDI), `sidvault-ui` (section « Portefeuilles », deux nouvelles commandes Tauri)

## 1. Contexte

`sidvault add-wallet` et `sidvault reveal-wallet-seed` existent déjà, entièrement en ligne de commande, en mode direct (jamais par l'agent) — voir `crates/sidvault-cli/src/commands/wallet.rs`, `crates/sidvault-core/src/wallet_seed/mod.rs`. C'est délibéré : la phrase mnémonique d'un portefeuille a la même gravité que le mot de passe maître (perte de fonds irrécupérable, pas de « changer le mot de passe » possible), donc `docs/design.md` §7.1 lui applique la même règle — elle ne doit jamais entrer dans un processus de classe `Renderer` (`sidvault-ui`, qui embarque WebView2) ni dans l'agent, dont le crate ne lie même pas `sidvault_core::wallet_seed`.

L'utilisateur a demandé un moyen d'ajouter et de consulter ses portefeuilles depuis `sidvault-ui`, « de manière sécurisée ». Cette spec couvre la solution retenue après discussion : une vraie fenêtre native (Win32/GDI), pas un formulaire dans la page web, déclenchée en sous-processus depuis `sidvault-ui`.

## 2. Ce que cette fonctionnalité livre

- Une section **« Portefeuilles »** dans `sidvault-ui`, listant les entrées de type `crypto-wallet` (titre + adresse publique) — **aucun nouveau message protocolaire** : l'adresse est déjà stockée dans le champ `username` standard d'une entrée (`crates/sidvault-cli/src/entry_input.rs::assemble_wallet`), donc déjà rendue par `ListEntries`, déjà en clair côté client (ni la classe `Renderer` ni l'agent n'apprennent rien de plus qu'aujourd'hui en affichant cette liste).
- Un bouton **« Ajouter un portefeuille… »** qui lance `sidvault.exe add-wallet --fenetre` en sous-processus, ouvrant une fenêtre native complète (mot de passe maître + fichier-clé, puis titre/adresse/note, puis saisie facultative de la phrase mnémonique).
- Un bouton **« Révéler la phrase… »** par ligne de portefeuille, qui lance `sidvault.exe reveal-wallet-seed <id> --fenetre`, ouvrant une fenêtre native (mot de passe maître + fichier-clé, puis affichage de la phrase avec un bouton Copier).
- `--fenetre` est un indicateur **additif** : sans lui, `add-wallet`/`reveal-wallet-seed` gardent leur comportement CLI textuel actuel, inchangé à l'octet près, pour quiconque les utilise directement au terminal.

## 3. Ce que cette fonctionnalité ne fait pas

- Pas de modification ni de suppression d'un portefeuille existant depuis cette fenêtre — hors de portée, symétrique à ce que le CLI ne fait pas non plus aujourd'hui (il n'y a pas de `sidvault edit-wallet`).
- Pas de copie automatique de la phrase mnémonique dans le presse-papiers à l'ouverture de l'écran de révélation — contrairement à `sidvault show`/`reveal-wallet-seed` en mode texte (qui copient par défaut), la fenêtre affiche la phrase et propose un bouton Copier explicite. Voir §6 pour la justification.
- Pas de passage par l'agent, dans aucun sens — cette fonctionnalité n'ajoute et ne modifie aucun message du protocole existant (`sidvault-proto`). L'agent n'apprend jamais qu'un portefeuille a été ajouté ou consulté.
- Pas de sélection multiple ni d'import en masse — un portefeuille à la fois, comme aujourd'hui.

## 4. Architecture

### 4.1 `sidvault-ui` : section Portefeuilles

- Nouveau panneau (même schéma que le panneau Paramètres livré cette session : un `#voile`-like, pas de routeur multi-page) ou une sous-section du panneau Paramètres existant — décision de présentation laissée à l'auteur du plan, tant que la liste et les deux boutons sont accessibles depuis l'écran principal du coffre déverrouillé.
- Liste construite à partir de `Liaison::list_entries()` (déjà existant), filtrée côté `sidvault-ui` sur `kind == EntryKindWire::CryptoWallet` — même schéma que `vue::machines_enrolees` filtrant `KeyslotKindWire::Machine` (livré cette session). Chaque ligne affiche le titre et l'adresse (`username`), jamais un secret.
- Deux nouvelles commandes Tauri, toutes deux `async` (elles attendent la fin d'un sous-processus, potentiellement plusieurs dizaines de secondes le temps qu'un humain saisisse un mot de passe) :
  - `ouvrir_ajout_portefeuille() -> Result<bool, UiError>` — lance `sidvault.exe add-wallet --fenetre`, attend sa sortie, rend `true` si le code de sortie indique un succès (un portefeuille a été ajouté), `false` sinon (annulation) — jamais une erreur pour une simple annulation.
  - `ouvrir_revelation_portefeuille(id: String) -> Result<(), UiError>` — lance `sidvault.exe reveal-wallet-seed <id> --fenetre`, attend sa sortie. Ne rend jamais la phrase : cette commande ne fait que déclencher une fenêtre qui affiche elle-même son contenu, dans son propre processus.
- Le chemin de `sidvault.exe` à lancer : résolu par le PATH du processus (même mécanisme que n'importe quel appel système), pas codé en dur — un utilisateur qui a suivi `scripts/install.ps1` l'a dans son PATH utilisateur.
- Ni l'identifiant de la ligne cliquée ni aucune autre donnée du coffre ne transite par un argument de ligne de commande contenant un secret — `id` (dans `ouvrir_revelation_portefeuille`) est un identifiant d'entrée, jamais un secret, au même titre que partout ailleurs dans ce protocole (`RevealArgs::id`, etc.). La ligne de commande d'un processus est lisible par toute la session Windows (rappel de la même règle déjà appliquée à `sidvault-cli`'s `__clipboard-clear`) — c'est pourquoi ni la phrase, ni le mot de passe maître, ni le fichier-clé ne sont jamais passés en argument, dans aucun sens, dans aucune direction.

### 4.2 `sidvault-cli` : indicateur `--fenetre`

- Ajouté à `Commande::AddWallet` et `Commande::RevealWalletSeed` dans `crates/sidvault-cli/src/bin/sidvault.rs`, comme un `#[arg(long = "fenetre")]` booléen sur chacune.
- Quand présent : `run_add_wallet`/`run_reveal_wallet_seed` bifurquent avant toute lecture au terminal (`terminal::read_line`, etc.) vers une nouvelle fenêtre Win32, plutôt que d'enchaîner les prompts texte actuels. Le reste de la logique métier (`commands::wallet::add_wallet`, `sidvault_core::wallet_seed`) est **entièrement réutilisé sans modification** — seule la couche de saisie/affichage change.
- Sans l'indicateur : zéro changement de comportement, zéro changement de sortie, pour compatibilité totale avec l'usage CLI existant et les scripts qui pourraient déjà s'appuyer dessus.

### 4.3 Nouvelle fenêtre native : structure partagée

- Nouveau module dans `sidvault-cli`, par exemple `crates/sidvault-cli/src/wallet_window/` (à l'image de `recovery_kit/` : `mod.rs`, un module par responsabilité), construit sur le même modèle que `crates/sidvault-agent/src/win32/unlock_window.rs` — `CreateWindowExW`, des contrôles `EDIT` standard (dont un avec `ES_PASSWORD` pour la phrase mnémonique et le mot de passe maître), aucun moteur de rendu, `panic = "abort"`-safe (pas de panique possible dans un `WNDPROC`).
- **Écran d'ouverture partagé par les deux flux** : mot de passe maître + chemin du fichier-clé (avec une valeur par défaut suggérée, comme le fait déjà `VaultPaths::default_keyfile()` côté agent) — reprend au plus près la disposition de `unlock_window.rs`, adaptée pour ce mode direct (pas d'agent à contacter, ouverture immédiate du fichier coffre par mot de passe, comme le fait déjà `commands::open`/`vault_ops::open` en CLI).
- **Écran spécifique au flux `add-wallet`** : titre, adresse (facultative), note (facultative), puis un choix « enregistrer la phrase maintenant ? » qui révèle un champ `EDIT` masqué pour la saisie de la phrase mnémonique.
- **Écran spécifique au flux `reveal-wallet-seed`** : la phrase affichée en clair (contrôle `STATIC` ou `EDIT` en lecture seule), avec un bouton Copier qui utilise le même mécanisme de presse-papiers à effacement automatique que le reste du produit (`docs/design.md` §7.4) plutôt que d'inventer un second chemin.
- Aucun écran, aucun titre de fenêtre, aucun message d'erreur ne porte jamais la phrase mnémonique, le mot de passe maître ou l'adresse — même discipline que `recovery_kit` (voir sa documentation de tête de module).

## 5. Sécurité

- **Rien de nouveau ne traverse l'agent ni `sidvault-ui`.** Cette fonctionnalité n'ajoute et ne modifie aucun message de `sidvault-proto`. La surface d'attaque de l'agent (toujours actif, accessible par pipe nommé) et de `sidvault-ui` (embarque WebView2) reste strictement identique à avant cette fonctionnalité.
- **La ligne de commande du sous-processus ne porte jamais de secret** — voir §4.1. Un secret passé en argument serait lisible par n'importe quel processus de la session Windows (`docs/design.md` a déjà établi cette règle pour `__clipboard-clear`).
- **La phrase mnémonique n'est copiée au presse-papiers que sur un geste explicite** (bouton Copier), jamais automatiquement à l'ouverture de l'écran de révélation — réduit la fenêtre d'exposition par rapport au comportement CLI actuel (qui copie par défaut), pour un secret dont la fuite est **irréversible et non révocable**, contrairement à un mot de passe.
- **`--fenetre` reste un mode explicite, jamais un défaut** : `add-wallet`/`reveal-wallet-seed` sans l'indicateur gardent leur comportement texte actuel — aucune régression pour un usage scripté ou automatisé existant, et aucune fenêtre ne surgit sans qu'on l'ait demandée.

## 6. Tests

- `sidvault-cli` : la logique métier (`commands::wallet::add_wallet`, assemblage des champs) reste testée telle quelle, sans changement — `--fenetre` ne touche à aucune de ces fonctions.
- Fenêtre native : tests d'intégration Win32 dans le style de `recovery_kit::window`'s `une_vraie_fenetre_s_affiche_puis_se_ferme_sur_demande` — création réelle de la fenêtre, fermeture programmatique, vérification qu'aucune panique ne se produit sur les cas limites (mot de passe vide, phrase mal formée, fermeture pendant la saisie). `Indisponible` (pas de station de fenêtre utilisable) reste un cas accepté, comme pour le kit de récupération, pour rester vert en intégration continue.
- `sidvault-ui` : `ouvrir_ajout_portefeuille`/`ouvrir_revelation_portefeuille` testées contre un `sidvault.exe` factice (script qui sort immédiatement avec un code connu) plutôt qu'un vrai binaire GDI — évite qu'un test d'intégration continue nécessite une session interactive Windows pour cette partie-là.
- Le filtrage `kind == CryptoWallet` de la liste des portefeuilles suit exactement le schéma déjà testé de `vue::machines_enrolees` (mélange de types d'entrée, vérifie que seules les bonnes lignes ressortent).

## 7. Notes pour l'auteur du plan

1. **Ampleur du travail Win32.** `unlock_window.rs` fait plus de 1000 lignes pour un seul écran de saisie (mot de passe + fichier-clé). Cette fenêtre en porte trois (ouverture, ajout, révélation) : prévoir un découpage en tâches à l'échelle de l'export TOTP fait cette session (fenêtre + pagination + commande CLI), pas d'une seule tâche.
2. **Décomposition suggérée, à valider au moment du plan** : livrer d'abord le flux « ajouter » (écran d'ouverture + formulaire d'ajout) comme premier lot testable et démontrable seul, puis le flux « révéler » (réutilise l'écran d'ouverture déjà construit, n'ajoute que l'écran d'affichage + bouton Copier) — plus petit une fois le premier lot en place.
3. **Réutilisation à vérifier avant d'écrire du code neuf** : les fonctions de dessin de contrôle, de police, de centrage de fenêtre etc. de `unlock_window.rs` sont-elles exportables telles quelles (`pub(crate)` suffisant, ou faut-il les dupliquer parce que `sidvault-cli` ne dépend pas de `sidvault-agent`, et inversement) ? Vérifier les dépendances de crate avant de décider où vit le code partagé — probablement un module Win32 générique si un jour un troisième client en a besoin, mais **ne pas** anticiper cette généralisation avant qu'un deuxième cas concret ne l'exige (YAGNI).
4. Cette spec ne modifie ni ne retire aucun message existant, aucune commande CLI existante sans son indicateur — travail strictement additif.
