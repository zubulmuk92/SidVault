# SidVault — Page Paramètres, Phase 1 : export du coffre et machines enrôlées

**Date :** 2026-08-23
**Statut :** approuvé, prêt pour le plan d'implémentation
**Portée :** `sidvault-proto`, `sidvault-agent`, `sidvault-ui` (Rust + `ui/`)

## 1. Contexte

L'utilisateur a demandé une section « Paramètres » regroupant les outils
indispensables au système de coffre : export du coffre chiffré, changement du
mot de passe maître, renouvellement de la clé de récupération, gestion des
sauvegardes, consultation des machines enrôlées.

Cinq outils, mais deux natures très différentes du point de vue de
`docs/design.md` §7.1 : trois d'entre eux (export, sauvegardes, machines
enrôlées) ne portent — ou n'ont pas besoin de porter — le mot de passe
maître ; les deux autres (changer le mot de passe, renouveler la clé de
récupération) le portent nécessairement, et `sidvault-ui` est de classe
`Renderer` — elle ne doit **jamais** le voir. Le périmètre a donc été
découpé en deux phases (voir le fil de discussion qui précède cette spec).
**Cette spec ne couvre que la Phase 1** : la page Paramètres elle-même,
l'export du coffre, et la consultation des machines enrôlées. Les
sauvegardes ont été reclassées en Phase 2 pendant la discussion (elles
écrasent le coffre courant — même rigueur que le mot de passe). La Phase 2
(mot de passe maître, clé de récupération, sauvegardes — trois fenêtres
natives pilotées par l'agent) fera l'objet d'une spec séparée une fois cette
Phase 1 livrée et son schéma de communication page-agent validé en usage
réel.

## 2. Ce que la Phase 1 livre

- Une nouvelle section « Paramètres », accessible depuis l'écran principal
  de `sidvault-ui`, dans le même style que le panneau de formulaire actuel
  (`#voile`) — pas de véritable routeur multi-page, cohérent avec
  l'application existante, qui n'en a pas.
- **Export du coffre chiffré** : un bouton qui ouvre une boîte de dialogue
  native « Enregistrer sous », puis demande à l'agent de copier le fichier
  `.svault` courant vers la destination choisie. Aucun déchiffrement,
  aucune transformation : une copie d'octets.
- **Machines enrôlées (consultation)** : une liste en lecture seule des
  keyslots de type `Machine` du coffre, obtenue via le message `ListKeyslots`
  déjà livré et déjà ouvert à toutes les classes — **aucun nouveau message
  protocolaire n'est nécessaire pour cette partie**.
- Deux entrées de menu **visibles mais désactivées**, avec une info-bulle
  « Arrive dans une prochaine version » : Changer le mot de passe maître,
  Renouveler la clé de récupération. Les sauvegardes n'apparaissent pas du
  tout dans cette phase — leur absence n'a pas besoin d'être annoncée, l'export
  du coffre couvre déjà le besoin de secours immédiat. Poser la forme finale
  de la page tout de suite pour les deux outils différés évite une deuxième
  refonte visuelle à la Phase 2, sans rien promettre qui ne soit pas déjà
  décidé.

## 3. Ce que la Phase 1 ne fait pas

- Pas de changement de mot de passe maître, pas de renouvellement de clé de
  récupération, pas de gestion des sauvegardes : Phase 2.
- Pas de suppression ou de renommage d'une machine enrôlée depuis cette
  page : Phase 1 est une consultation, pas une gestion. Retirer un keyslot
  machine exige `RemoveKeyslot`, qui n'est pas implémenté dans cette
  ossature (`crates/sidvault-proto/src/policy.rs`, commentaire de
  `is_terminal_only`) — hors de portée de toute façon.
- Pas de nom lisible pour une machine enrôlée au-delà de ce que le format de
  fichier porte déjà (`label_id`, un identifiant technique — voir §6.3).
  Lui donner un nom humain (« PC du bureau ») exigerait une extension du
  format `.svault` qui n'existe pas aujourd'hui et n'est pas demandée ici.

## 4. Architecture

### 4.1 Nouveau message protocolaire : `ExportVault`

Un seul nouveau message, `Request::ExportVault { destination: String }` →
`Response::Ok` ou `Response::Error`.

- **Classes autorisées** : `Terminal` et `Renderer` — le fichier `.svault`
  copié reste chiffré, donc pas un secret que `Renderer` ne pourrait pas
  voir (contrairement au mot de passe maître). `Browser` est exclu : cette
  extension n'a aucun besoin d'exporter le coffre, et l'ouverture de cette
  capacité à une page web serait une surface inutile.
- **État requis** : `RequiredState::Any`. Copier des octets chiffrés
  n'exige pas que le coffre soit déverrouillé — c'est délibérément la
  même logique que `lister-sauvegardes`/`restaurer-sauvegarde` côté CLI,
  qui opèrent eux aussi sans déverrouillage. `handle_export_vault` doit
  cependant vérifier explicitement l'existence du fichier coffre et rendre
  `ErrorKind::NoVault` sinon — le même garde-fou que les autres messages
  à état `Any` qui touchent quand même le fichier (voir comment `Status`
  traite ce cas, à suivre à l'identique).
- **Erreurs** : pas de nouveau variant `ErrorKind`. Un échec de copie
  (destination invalide, permission refusée, disque plein) rend
  `ErrorKind::Internal`, avec le détail réel journalisé localement et
  indexé par l'identifiant de corrélation — exactement la discipline déjà
  en place pour les échecs internes ailleurs dans l'agent (jamais de
  détail sur le fil, jamais de chemin de fichier de la machine de
  l'utilisateur dans une réponse). `NoVault` reste distinct et explicite.
- **`destination` n'est pas un secret** : c'est un chemin de fichier choisi
  par l'utilisateur sur sa propre machine. Rien à protéger de plus qu'un
  autre argument de commande ordinaire.

### 4.2 Agent : `handle_export_vault`

Vit à côté de `handle_list_entries` dans `actor.rs`. Logique :

1. Vérifie que le fichier coffre existe (`store::vault_exists`) — sinon
   `ErrorKind::NoVault`.
2. Lit les octets du fichier coffre (`store::read_vault_bytes` — déjà
   utilisé ailleurs dans l'agent, pas de nouvelle primitive de lecture).
3. Écrit ces octets à `destination`, **par fichier temporaire puis
   renommage** dans le même dossier que la destination, pour ne jamais
   laisser un fichier partiel si l'écriture est interrompue (disque plein,
   éjection d'un support amovible). **Ce n'est pas un réemploi direct de
   `store::write_vault_atomically`**, qui est câblée sur le chemin du
   coffre lui-même (`VaultPaths::vault()`) et non sur un chemin arbitraire
   choisi par l'utilisateur ; une petite fonction dédiée dans le même
   fichier ou un nouveau module `export.rs`, suivant le même schéma
   (fichier temporaire adjacent, renommage), est le choix le plus simple —
   généraliser `write_vault_atomically` pour accepter un chemin arbitraire
   est une option pour l'auteur du plan si ça se révèle plus simple à
   l'usage, mais ce n'est pas exigé par cette spec.
4. Rend `Response::Ok`.

Aucune lecture de l'en-tête, aucun accès à `self.unlocked` : le coffre
verrouillé ou non n'a aucune incidence sur cette copie.

### 4.3 `sidvault-ui` : machines enrôlées

- `Liaison` gagne `list_keyslots(&mut self) -> Result<Vec<KeyslotSummary>, UiError>`,
  au même schéma exact que `list_entries` (ligne 156 de `liaison.rs`).
- Nouvelle commande Tauri `lister_machines(etat) -> Result<Vec<MachineRow>, UiError>`
  dans `commands.rs`, qui appelle `list_keyslots`, filtre sur
  `kind == KeyslotKindWire::Machine`, et projette chaque entrée en
  `MachineRow { label_id: u64 }` (une structure dédiée côté UI plutôt que de
  réexposer `KeyslotSummary` tel quel à la page — même principe que
  `EntryRow::from_summary` existant, qui ne réexpose pas non plus
  `EntrySummary` brut).
- Rendu : une simple liste, un identifiant par ligne (`label_id` en
  hexadécimal ou décimal — choix de present­ation laissé à l'implémentation,
  cohérent avec l'identifiant de coffre déjà affiché ailleurs en
  hexadécimal groupé). Aucune action sur ces lignes en Phase 1.

### 4.4 `sidvault-ui` : export du coffre

- Nouvelle dépendance : `tauri-plugin-dialog` (boîte de dialogue native
  « Enregistrer sous »), à ajouter au `Cargo.toml` de `sidvault-ui` et à sa
  configuration Tauri (`tauri.conf.json`, capacités). Choix de nom de
  fichier par défaut suggéré : `sidvault-YYYY-MM-DD.svault`, la date du
  jour telle que rendue par le système — aucune dépendance à
  `sidvault-cli::time_fmt` requise (pas de dépendance croisée entre
  clients), une fonction équivalente minimale suffit ici si le plugin ne
  fournit pas déjà cette info.
- `Liaison` gagne `export_vault(&mut self, destination: &str) -> Result<(), UiError>`.
- Nouvelle commande Tauri `exporter_coffre(etat, destination: String) -> Result<(), UiError>`.
- Page : bouton « Exporter le coffre… » dans le panneau Paramètres → ouvre
  le dialogue via l'API JS du plugin → si une destination est choisie,
  appelle `exporter_coffre` → affiche un message de confirmation avec le
  chemin, ou l'erreur rendue par l'agent, dans la même zone de messages que
  le reste de l'application (`#messages`, déjà utilisée par le code
  existant — voir `index.html` ligne 237).

### 4.5 Panneau Paramètres

- Nouveau bloc dans `index.html`, masqué par défaut (`hidden`), ouvert par
  un nouveau bouton dans la barre d'en-tête (`.actions-barre`), à côté de
  « Verrouiller ». Fermeture par un bouton « Fermer » ou la touche Échap,
  au même schéma que le panneau de formulaire existant (`#voile`).
- Contenu, dans l'ordre : Export du coffre (bouton + description d'une
  ligne), Machines enrôlées (liste), puis les deux entrées désactivées de
  Phase 2 (Changer le mot de passe maître, Renouveler la clé de
  récupération), visuellement distinctes (grisées) et annoncées comme à
  venir.

## 5. Tests

- **`sidvault-proto`** : test de compatibilité de trame pour `ExportVault`
  (encodage/décodage), au même schéma que les tests déjà écrits pour
  `ListArgs`/`ExportVault` — pas de champ optionnel ici (`destination` est
  obligatoire, pas de rétrocompatibilité à assurer pour un message tout
  neuf).
- **`sidvault-agent`** :
  - `handle_export_vault` : destination valide → fichier copié, contenu
    identique bit-à-bit au fichier source (comparaison directe, pas une
    assertion sur la taille seule) ; destination dans un dossier
    inexistant → `Internal` ; coffre absent → `NoVault` ; le coffre peut
    être **verrouillé** pendant l'export sans que ça échoue (test dédié —
    c'est la propriété qui justifie `RequiredState::Any`) ; un coffre dont
    le contenu est volontairement invalide (octets aléatoires en tête de
    fichier) s'exporte quand même à l'identique, pour vérifier qu'aucun
    déchiffrement n'est tenté en chemin.
  - `policy.rs` : `ExportVault` accessible à `Terminal`/`Renderer`, refusé
    à `Browser` — test ajouté à la table existante.
- **`sidvault-ui`** :
  - `Liaison::list_keyslots`/`export_vault` contre un agent factice de
    test (même schéma que les tests existants de `liaison.rs`, si un tel
    factice existe déjà — sinon, au même schéma que les tests de
    `list_entries`).
  - Filtrage `kind == Machine` dans `lister_machines` : un coffre avec des
    keyslots de plusieurs types ne rend que les `Machine`.
  - `MachineRow`/projection : test de la structure rendue à la page.

## 6. Notes pour l'auteur du plan

1. **Vérifier avant d'écrire le message protocolaire** si un
   `RequestKind`/`Response` supplémentaire casse une correspondance
   exhaustive existante ailleurs dans le workspace (comme pour
   `OriginMatch` récemment) — grep `RequestKind::` et `Response::` avant de
   commencer, mettre à jour chaque site.
2. **`tauri-plugin-dialog`** : vérifier la version compatible avec Tauri 2
   déjà utilisée par ce projet (`Cargo.toml` de `sidvault-ui` : `tauri =
   "2"`), et les capacités à déclarer dans `crates/sidvault-ui/capabilities/`
   (dossier déjà présent — suivre son schéma existant).
3. **`label_id` d'un keyslot `Machine`** : vérifier dans
   `crates/sidvault-core/src/keyslot.rs` et `crates/sidvault-agent/src/convert.rs`
   ce que cette valeur représente exactement avant de décider comment
   l'afficher (§4.3) — cette spec ne tranche pas le format d'affichage,
   seulement le filtre et la source de données.
4. Cette spec ne modifie ni ne retire aucun message existant — travail
   strictement additif, comme les deux chantiers précédents de cette
   session (export TOTP, filtrage par origine de `ListEntries`).
