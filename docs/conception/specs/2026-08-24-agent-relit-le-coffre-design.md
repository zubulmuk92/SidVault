# SidVault — L'agent relit le coffre à chaque déverrouillage

**Date :** 2026-08-24
**Statut :** approuvé, prêt pour le plan d'implémentation
**Portée :** `sidvault-agent` (`crates/sidvault-agent/src/actor.rs`) uniquement — aucun changement de protocole, aucun changement côté client

## 1. Contexte

`sidvault-agent` lit le fichier coffre chiffré **une seule fois**, à la construction de l'`Actor` (`crates/sidvault-agent/src/actor.rs`, autour de la ligne 255), et garde ces octets dans `self.vault_bytes` pour toute la durée de vie du processus. `handle_unlock` déchiffre à partir de cette copie en mémoire (`self.vault_bytes.clone()`), jamais du disque. `Status` (`fn status`) répond `vault_present: self.vault_bytes.is_some()` — la même copie figée.

Ce comportement était déjà connu et documenté comme limite acceptée pour `sidvault change-mot-de-passe` (mode direct, réécrit le fichier hors du pipe de l'agent) : la commande imprime elle-même « si un agent tourne, il détient encore l'ancienne clé, redémarrez-le ». Ce soir, la fenêtre native `wallet_window::ajout` (voir `docs/conception/specs/2026-08-23-fenetre-portefeuille-design.md`) a rendu ce même chemin **atteignable en un clic depuis `sidvault-ui`**, avec l'agent déverrouillé par construction au moment du clic — l'utilisateur a constaté le symptôme concrètement : un portefeuille ajouté n'apparaît pas dans la liste tant que l'agent n'est pas redémarré à la main.

Un simple verrouillage puis redéverrouillage **ne suffit pas** : `handle_unlock` réutilise `self.vault_bytes`, jamais rafraîchi. Seul un redémarrage complet du processus relit le fichier.

## 2. Ce que cette fonctionnalité livre

- `handle_unlock` relit le fichier coffre depuis le disque à chaque tentative de déverrouillage, au lieu de réutiliser une copie figée depuis le démarrage de l'agent.
- `Status` vérifie l'existence du fichier en direct (`store::vault_exists`) plutôt que `self.vault_bytes.is_some()`.
- Conséquence pour l'utilisateur : n'importe quelle écriture externe du fichier coffre (portefeuille ajouté par la fenêtre native, mot de passe changé en CLI, restauration d'une sauvegarde) devient visible au **prochain verrouillage/déverrouillage**, sans redémarrer l'agent. Ferme le problème pour les portefeuilles, et referme au passage la limite déjà documentée pour `change-mot-de-passe`.

## 3. Ce que cette fonctionnalité ne fait pas

- Ne change rien pour un coffre **déjà déverrouillé** : `self.unlocked` (le coffre déchiffré en mémoire d'une session en cours) n'est mis à jour qu'à un nouveau déverrouillage. Une session ouverte ne se met pas à jour toute seule en plein milieu — ce serait un changement de comportement bien plus large, non demandé, et potentiellement surprenant (une entrée qui change sous les pieds d'un client en train de la modifier).
- N'ajoute aucun message protocolaire, ne touche à rien dans `sidvault-proto` ni dans les clients (`sidvault-cli`, `sidvault-ui`, l'extension).
- Ne fait pas apparaître automatiquement un coffre créé après coup **sans déverrouillage** entre-temps pour la lecture complète — `Status` reflète l'existence du fichier à jour, mais son **contenu** n'est relu qu'à un `Unlock`. C'est cohérent avec la portée demandée (résoudre le symptôme constaté), pas une refonte de la fraîcheur de toutes les données de l'agent.
- Ne touche à aucune fenêtre native, à aucun client CLI existant : ce sont eux qui bénéficient du changement, aucun n'a besoin d'être modifié.

## 4. Architecture

### 4.1 Ordre des contrôles dans `handle_unlock`, et pourquoi il ne change pas

Le commentaire de tête de `handle_unlock` documente déjà un ordre délibéré : (1) le coffre existe-t-il, (2) la temporisation est-elle écoulée, (3) les identifiants ouvrent-ils le coffre — dans cet ordre précisément, pour qu'un refus par temporisation ne coûte jamais de dérivation Argon2id, et qu'un refus d'existence ne coûte même pas la temporisation.

Cette fonctionnalité **respecte cet ordre à l'identique**, en insérant la relecture complète du fichier à l'endroit qu'occupe aujourd'hui `self.vault_bytes.clone()` — c'est-à-dire **après** le contrôle de temporisation, juste avant l'analyse du format et la tentative de déverrouillage :

1. **Existence** — `store::vault_exists(&self.paths)` (déjà une fonction existante, un simple test de présence du fichier, pas une lecture de contenu) remplace `self.vault_bytes.is_some()` pour ce premier contrôle. Coût : négligeable, comme aujourd'hui.
2. **Temporisation** — inchangé.
3. **Lecture et déverrouillage** — `store::read_vault_bytes(&self.paths)` (déjà une fonction existante, utilisée ailleurs dans l'agent) remplace `self.vault_bytes.clone()`. Le résultat remplace `self.vault_bytes` (le champ reste, mais son contenu est maintenant rafraîchi à chaque tentative plutôt que figé une fois pour toutes), puis `LockedVault::parse` et `.unlock(&credentials)` opèrent sur cette copie fraîche exactement comme aujourd'hui sur l'ancienne.

Aucune étape n'est ajoutée, aucune n'est réordonnée — seule la source des octets change, au seul endroit où elle est déjà lue.

### 4.2 `Status`

`fn status(&self) -> StatusInfo` : le champ `vault_present` devient `store::vault_exists(&self.paths)` au lieu de `self.vault_bytes.is_some()`. Aucun autre champ de `StatusInfo` ne change.

### 4.3 Gestion d'erreurs de la relecture

- **Fichier absent** au moment du contrôle d'existence (étape 1 ci-dessus) : `ErrorKind::NoVault`, comportement identique à aujourd'hui.
- **Fichier disparu entre l'étape 1 et la lecture complète** (fenêtre de temps minuscule, mais réelle — un fichier local peut en théorie être supprimé par un autre processus entre les deux appels) : `store::read_vault_bytes` rend une erreur d'E/S. Traitée comme un échec d'identifiants (`ErrorKind::InvalidCredentials`) plutôt qu'une nouvelle variante d'erreur — cohérent avec la règle déjà appliquée à la temporisation : ne jamais distinguer à l'extérieur du protocole les raisons d'un refus de déverrouillage, seul le journal local du raisonnement de l'agent (`journal::unlock_attempt`, déjà utilisé pour les échecs existants) porte la vraie cause, avec l'identifiant de corrélation de la requête.
- **Le fichier a changé de contenu** entre deux tentatives (mot de passe changé ailleurs, sauvegarde restaurée, coffre recréé) : aucun cas spécial à écrire — soit les identifiants fournis ouvrent le nouveau contenu et le déverrouillage réussit sur les données à jour, soit ils ne l'ouvrent pas et c'est un refus d'identifiants ordinaire. La relecture systématique résout ce cas sans branche supplémentaire.

## 5. Tests

- **Le test qui prouve directement le symptôme constaté** : écrire un coffre de test, démarrer l'acteur, puis modifier le fichier sur disque **après** le démarrage (ajouter une entrée en écrivant directement via `sidvault-core`/`sidvault_agent::store::write_vault_atomically`, simulant ce que fait `wallet_window::ajout` en mode direct), déverrouiller par le protocole, vérifier que `ListEntries` rend la nouvelle entrée. Ce test doit **échouer avant** ce changement et **passer après** — c'est la preuve la plus directe que la correction ferme le bon problème.
- **`Status` reflète un coffre créé après le démarrage de l'agent, sans déverrouillage** : démarrer l'acteur sans fichier coffre (`vault_present: false` attendu), créer le fichier après coup, interroger `Status` à nouveau, vérifier `vault_present: true` sans avoir envoyé `Unlock`.
- **Non-régression de la temporisation** : les tests existants qui vérifient qu'un refus par temporisation ne consomme pas de tentative de dérivation doivent rester verts sans modification — la relecture n'a lieu qu'après ce contrôle, donc une tentative temporisée ne touche jamais le disque pour le contenu complet.
- **Non-régression du refus d'identifiants ordinaire** : les tests existants de mot de passe erroné sur un coffre inchangé doivent rester verts sans modification.
- **Un coffre déjà déverrouillé ne se met pas à jour tout seul** : test qui déverrouille, modifie le fichier sur disque, interroge `ListEntries` **sans reverrouiller**, et vérifie que la réponse reflète encore l'ancien contenu — la propriété du §3 énoncée explicitement, pas seulement supposée.

## 6. Notes pour l'auteur du plan

1. Changement à un seul fichier (`crates/sidvault-agent/src/actor.rs`) plus ses tests (`crates/sidvault-agent/tests/wire.rs`) — pas de découpage en plusieurs tâches nécessaire, contrairement aux deux chantiers précédents de cette session.
2. `store::vault_exists` et `store::read_vault_bytes` existent déjà (`crates/sidvault-agent/src/store.rs`) et sont déjà utilisés ailleurs dans l'agent — aucune nouvelle primitive de bas niveau à écrire.
3. Vérifier avant d'écrire le code si `self.vault_bytes` a d'autres lecteurs que `handle_unlock` et `status()` dans `actor.rs` (`grep -n "vault_bytes" crates/sidvault-agent/src/actor.rs`) — cette spec suppose que non, mais c'est à confirmer plutôt qu'à supposer.
4. Cette spec ne modifie ni ne retire aucun message existant, aucune fonction publique de `store.rs` — travail strictement interne à `Actor`.
