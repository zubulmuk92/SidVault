# SidVault — Validation BIP-39 des phrases mnémoniques, et vérification d'une sauvegarde papier

**Date :** 2026-09-07
**Statut :** approuvé, prêt pour le plan d'implémentation
**Portée :** `sidvault-core` (`wallet_seed`, `error`), `sidvault-cli` (`add-wallet`, nouvelle commande `verify-wallet-seed`, `wallet_window/`), `sidvault-ui` (une commande Tauri, un bouton par ligne de portefeuille)

## 1. Contexte

`sidvault add-wallet` enregistre la phrase mnémonique d'un portefeuille dans
`vault.walletseeds`, un fichier scellé avec la clé du coffre mais hors du
`.svault`, qu'aucun chemin de code de `sidvault-agent` ne sait lire — voir
`crates/sidvault-core/src/wallet_seed/mod.rs` et la spec du 2026-08-23.

La validation de la phrase, elle, s'arrête à mi-chemin. `WalletSeed::parse`
contrôle deux choses : que la phrase compte 12 ou 24 mots, et que chaque mot
appartient à la liste anglaise standard. Elle ne contrôle **pas** la somme de
contrôle que la norme BIP-39 place à la fin de chaque phrase.

La conséquence est concrète. Un mot recopié de travers mais présent dans la
liste — `quiz` tapé `quick`, `advice` tapé `advance` — est accepté sans un
mot. La phrase enregistrée est alors inutilisable, et rien ne le signale : on
l'apprend le jour où on en a besoin, c'est-à-dire le seul jour où c'est trop
tard. C'est exactement la classe de perte que ce module existe pour éviter, et
contre laquelle la norme prévoit déjà le garde-fou que ce code n'utilise pas.

L'ordre de grandeur : la somme de contrôle occupe 4 bits sur une phrase de 12
mots, 8 bits sur une phrase de 24. Une phrase fausse a donc aujourd'hui 100 %
de chances d'être acceptée, contre 1 sur 16 (12 mots) ou 1 sur 256 (24 mots)
une fois ce jalon livré.

Ce jalon est le premier de deux : celui-ci ferme le trou de validation, le
suivant (« gérer, pas seulement ajouter » : modifier un portefeuille,
attacher ou remplacer une graine, section dédiée dans l'UI) aura sa propre
spec. Cet ordre est délibéré — rendre l'enregistrement d'une graine plus
facile avant de le rendre plus sûr ne ferait que faciliter l'enregistrement
d'une graine fausse.

## 2. Ce que ce jalon livre

1. **La somme de contrôle BIP-39, vérifiée dans le noyau.** Dans
   `WalletSeed::parse`, donc partagée sans copie par le chemin terminal et par
   la fenêtre native.
2. **Les longueurs 15, 18 et 21 mots acceptées.** Elles sont exclues
   aujourd'hui par prudence, pour resserrer une validation faible ; la somme
   de contrôle rend cette prudence inutile, et ces trois longueurs sont
   légitimes au sens de la norme.
3. **Un contournement explicite du contrôle**, parce que certaines phrases
   parfaitement réelles échouent au contrôle BIP-39 *par construction* :
   `--sans-controle` sur `add-wallet` en mode terminal, une case à cocher dans
   la fenêtre native. Voir §4.3 pour la justification.
4. **Trois refus distincts** au lieu du seul `InvalidMnemonic` : mauvais
   nombre de mots, mot absent de la liste, somme de contrôle invalide. Chacun
   reste une constante — jamais un format, jamais un mot, jamais une position.
5. **`sidvault verify-wallet-seed <id>`**, et son bouton « Vérifier… » dans
   `sidvault-ui` : on tape la phrase qu'on a sur papier, SidVault répond si
   c'est bien celle enregistrée, **sans jamais rien afficher d'autre**. C'est
   le seul moyen de contrôler une sauvegarde papier sans l'exposer.

## 3. Ce que ce jalon ne fait pas

- **Aucune modification ni remplacement d'une graine existante**, ni
  d'attachement d'une graine à un portefeuille créé sans elle — c'est le jalon
  suivant.
- **Aucune métadonnée nouvelle** : réseau, chemin de dérivation, passphrase
  BIP-39 (« 25ᵉ mot »), xpub restent hors sujet. Ils touchent le format
  d'entrée et demandent leur propre spec.
- **Aucune liste de mots autre que l'anglaise.**
- **Aucune sauvegarde ni aucun export de `vault.walletseeds`.** Le choix
  documenté dans `crates/sidvault-cli/src/paths.rs` — ne pas disséminer une
  graine dans un historique que personne n'audite — est reconduit
  explicitement.
- **Aucune revalidation des graines déjà enregistrées, donc aucune
  migration.** Une graine relue depuis le fichier passe par
  `depuis_contenu_dechiffre`, pas par `parse` : rien de ce qui est stocké
  aujourd'hui ne devient illisible demain, y compris une graine que le
  nouveau contrôle refuserait à la saisie.
- **Aucun message de `sidvault-proto`, aucun passage par l'agent.** La surface
  de l'agent reste identique à l'octet près, et la fonctionnalité Cargo
  `wallet-seed` reste désactivée dans son binaire.

## 4. Architecture

### 4.1 `sidvault-core` : deux portes d'entrée, une seule construction

L'algorithme, tel que la norme le définit. Chaque mot vaut son indice sur 11
bits dans la liste ; la concaténation de ces indices donne `ENT + CS` bits,
où `CS = ENT / 32`. Les `ENT` premiers bits sont l'entropie ; les `CS`
derniers doivent être égaux aux `CS` premiers bits de `SHA-256(entropie)`.

| Mots | Bits totaux | ENT | CS |
|---|---|---|---|
| 12 | 132 | 128 | 4 |
| 15 | 165 | 160 | 5 |
| 18 | 198 | 192 | 6 |
| 21 | 231 | 224 | 7 |
| 24 | 264 | 256 | 8 |

`ENT` est toujours un multiple de 8 : la conversion en octets est exacte,
sans bourrage. `sha2` est déjà une dépendance de `sidvault-core`
(`crates/sidvault-core/Cargo.toml`) — aucune dépendance nouvelle dans ce
jalon, ni ici ni ailleurs.

Deux fonctions publiques, une seule construction privée derrière :

- `WalletSeed::parse(mots) -> Result<Self>` — nombre de mots, appartenance à
  la liste, **puis** somme de contrôle. C'est le chemin par défaut, celui que
  prennent le terminal et la fenêtre sans geste supplémentaire.
- `WalletSeed::parse_sans_controle(mots) -> Result<Self>` — nombre de mots et
  appartenance seulement. Réservé aux deux cas de §4.3 et §4.4.

Aucune correction automatique dans ni l'une ni l'autre — casse et espaces de
bord restent la responsabilité de l'appelant, comme aujourd'hui. Cette règle
ne bouge pas : corriger en silence, c'est masquer une faute de saisie.

Les trois variantes d'erreur remplacent `InvalidMnemonic` dans
`crates/sidvault-core/src/error.rs`, toutes trois derrière
`#[cfg(feature = "wallet-seed")]` comme elle :

- `MnemonicWordCount` — « il faut 12, 15, 18, 21 ou 24 mots »
- `MnemonicUnknownWord` — « un des mots n'appartient pas à la liste BIP-39
  anglaise »
- `MnemonicChecksum` — « ces mots sont tous valides, mais leur somme de
  contrôle ne l'est pas : c'est presque toujours une faute de recopie »

**Aucune ne porte de position ni de mot, et aucune n'énonce le nombre de mots
saisis.** La proposition initiale prévoyait de nommer la position du mot
inconnu ; la note de tête de `wallet_window/ajout.rs` a déjà tranché
l'inverse pour ce produit — « les messages sont des constantes, jamais des
formats » — et cette règle l'emporte. Distinguer les trois *natures* de refus
suffit à guider la correction, sans rien dire du contenu de la phrase à qui
regarde l'écran par-dessus l'épaule.

### 4.2 `sidvault-core` : la comparaison

`WalletSeedStore::verifie(&self, id: &EntryId, candidate: &WalletSeed) -> Option<bool>`

`None` quand aucune graine n'est enregistrée pour cette entrée — un état
distinct de « ça ne correspond pas », que l'appelant doit pouvoir dire
autrement à l'utilisateur.

La comparaison est à temps constant sur le contenu (`subtle`, déjà une
dépendance de `sidvault-core`), sur les deux phrases sérialisées en un tampon
`Zeroizing` canonique — mots joints par une espace simple, tels que
`WalletSeed` les détient déjà normalisés.

Limite assumée et documentée dans le code : la **longueur** de la phrase
enregistrée reste distinguable au temps, puisque deux tampons de tailles
différentes ne se comparent pas en temps constant. C'est un fait de 3 bits
(laquelle des cinq longueurs) sur un secret de 128 à 256 bits, et il ne
conduit à aucun chemin vers son contenu. Le noter plutôt que prétendre le
contraire.

### 4.3 `sidvault-cli` : `--sans-controle`, et pourquoi il existe

Les graines **Electrum** utilisent la même liste de 2048 mots anglais mais un
schéma de contrôle différent, incompatible avec celui de BIP-39 : elles
échouent au contrôle par construction. Aujourd'hui SidVault les accepte. Un
contrôle strict sans échappatoire rendrait donc quelqu'un incapable
d'enregistrer sa vraie graine dans son propre coffre — un remède pire que le
mal.

`--sans-controle`, sur `add-wallet` uniquement :

- **Absent** (le défaut, et le cas de tous les jours) : `parse`, contrôle
  compris.
- **Présent** : `parse_sans_controle`, et une ligne imprimée qui dit
  exactement ce qui a été sauté — jamais une acceptation muette.
- **Présent avec `--fenetre`** : la case à cocher de la fenêtre s'ouvre
  déjà cochée. C'est la case qui décide, dans tous les cas : une seule règle,
  visible à l'écran, plutôt qu'un indicateur dont l'effet se devine.

L'indicateur est **additif** : sans lui, rien ne change pour qui l'ignore, sauf
la sévérité du contrôle — qui est précisément l'objet de ce jalon. Il n'est
jamais mémorisé d'un portefeuille au suivant.

Dans la fenêtre, la case vit sous le champ de saisie de la phrase, décochée,
et n'est pas nécessaire au parcours normal. Le message `ETAT_GRAINE_REFUSEE`
actuel se scinde en trois constantes, une par nature de refus, la troisième
(somme de contrôle) mentionnant l'existence de la case.

### 4.4 `sidvault-cli` : `verify-wallet-seed`

```
sidvault verify-wallet-seed <selecteur> [--fenetre]
```

Toujours en mode direct, jamais par l'agent, pour la même raison que ses deux
voisines. Le parcours : mot de passe maître et fichier-clé, puis la phrase à
vérifier, saisie masquée, puis le verdict.

**Le candidat est lu avec `parse_sans_controle`, délibérément.** Cette
commande n'écrit rien : une phrase dont la somme de contrôle échoue ne
correspondra tout simplement pas à celle enregistrée, et le contrôle
n'apporterait donc aucune protection ici. En échange, une graine Electrum
enregistrée via §4.3 se vérifie normalement, sans avoir à répéter
l'échappatoire.

**Le verdict s'affiche, il n'est jamais encodé dans le code de sortie.** Un
code de sortie qui porterait « ça correspond / ça ne correspond pas » ferait
de cette commande un oracle qu'un script local pourrait interroger en boucle
pour tester des phrases. Les codes de sortie disent donc seulement si la
comparaison a **pu** avoir lieu :

- `0` — la comparaison a eu lieu, son verdict a été montré à l'utilisateur.
- non nul — elle n'a pas pu avoir lieu : sélecteur qui ne désigne aucune
  entrée, aucune graine enregistrée pour celle-ci, magasin illisible, ou
  abandon.

Conséquence assumée : la commande n'est pas scriptable. C'est une
vérification interactive d'une sauvegarde papier ; la rendre scriptable, ce
serait construire l'oracle.

`--fenetre` ouvre la même famille de fenêtre que les deux autres flux :
l'écran d'ouverture de `wallet_window::ouverture` tel quel, puis un écran de
vérification — un champ `ES_PASSWORD`, un bouton « Vérifier », une étiquette
de verdict. Un verdict négatif ne referme pas la fenêtre et ne vide pas le
champ, même raison qu'à l'ajout : retaper vingt-quatre mots pour une faute
sur l'un d'eux ferait abandonner la vérification, c'est-à-dire le résultat
que cet écran existe pour obtenir.

### 4.5 `sidvault-ui`

Une commande Tauri, sur le modèle exact des deux existantes :

```rust
#[tauri::command(async)]
pub fn ouvrir_verification_portefeuille(id: String) -> Result<bool, UiError>
```

Elle lance `sidvault verify-wallet-seed <id> --fenetre` et rend ce que rend
`lancer` : **si le processus est allé au bout, jamais son verdict.** Ce point
mérite un commentaire appuyé à côté de la fonction, parce que c'est
exactement la relecture erronée qu'un lecteur pressé en fera : le booléen
qu'elle rend a la même signification que celui de
`ouvrir_revelation_portefeuille` — la fenêtre s'est ouverte et a fini son
travail — et la classe `Renderer` n'apprend rien de la phrase, pas même si
celle que l'utilisateur vient de taper était la bonne.

Côté page : un bouton « Vérifier… » par ligne de portefeuille, à côté de
« Révéler la phrase… », dans le panneau où la liste vit déjà. La promotion des
portefeuilles en section à part entière appartient au jalon suivant.

## 5. Sécurité

- **Rien de nouveau ne traverse l'agent ni `sidvault-ui`** : aucun message de
  `sidvault-proto` ajouté ou modifié, `wallet-seed` toujours désactivée dans
  le binaire de l'agent. La surface d'attaque des deux processus permanents
  est inchangée.
- **Le verdict de vérification ne franchit aucune frontière** : ni vers un
  processus de classe `Renderer`, ni vers un code de sortie (§4.4). Il n'existe
  que sur l'écran de la fenêtre native ou dans le terminal qui a lancé la
  commande.
- **Les messages restent des constantes**, sans mot, sans position, sans
  nombre de mots saisis (§4.1) — la règle déjà posée par
  `wallet_window/ajout.rs` s'applique aux trois nouvelles erreurs.
- **Le contournement est un geste conscient, jamais un défaut**, jamais
  mémorisé d'un portefeuille au suivant, et toujours annoncé quand il
  s'applique (§4.3).
- **Aucun fichier nouveau, aucune clé nouvelle, aucune dérivation nouvelle.**
  Le format de `vault.walletseeds` est inchangé à l'octet près.
- **Aucune ligne de commande ne porte de secret** : `verify-wallet-seed` prend
  un identifiant d'entrée, jamais une phrase — même règle que partout
  ailleurs, la ligne de commande d'un processus étant lisible par toute la
  session Windows.

## 6. Tests

**Noyau, contrôle :**

- Les vecteurs officiels BIP-39 anglais (quelques-uns, embarqués : entropie
  nulle, entropie pleine, un cas intermédiaire, en 12 et en 24 mots) sont
  acceptés par `parse`.
- Chaque vecteur avec **un** mot remplacé par un autre mot de la liste —
  substitutions choisies d'avance, vérifiées comme brisant effectivement le
  contrôle, jamais tirées au hasard — est refusé par `MnemonicChecksum`.
- 15, 18 et 21 mots valides sont acceptés ; 11, 13, 23 et 25 sont refusés par
  `MnemonicWordCount`.
- Un mot hors liste donne `MnemonicUnknownWord`, y compris quand le nombre de
  mots est correct.
- `parse_sans_controle` accepte une phrase que `parse` refuse sur la somme de
  contrôle, et refuse les deux autres natures.

**Noyau, comparaison :**

- `verifie` rend `Some(true)` sur la phrase exacte, `Some(false)` sur une
  phrase qui n'en diffère que par un mot, `None` quand aucune graine n'est
  enregistrée pour cet identifiant.
- Aller-retour : une graine enregistrée par le chemin sans contrôle se relit
  et se vérifie normalement — la preuve que §3 (« aucune migration ») tient.

**Fenêtre native :** même schéma que les tests existants de `ajout.rs` et
`revelation.rs` — création réelle, fermeture programmatique, `Indisponible`
toléré en intégration continue. Cas limites : champ vide, case cochée puis
décochée, verdict négatif qui laisse la fenêtre ouverte et le champ intact.

**`sidvault-ui` :** `ouvrir_verification_portefeuille` contre un exécutable
factice à code de sortie connu, comme les deux commandes existantes. Et un
test qui **épingle la règle** de §4.4 : le résultat de la commande ne doit pas
varier selon un code de sortie « qui ressemblerait à un verdict ».

**Non-régression :** la suite existante des portefeuilles doit rester verte
sans modification de comportement, hors les fixtures listées en §7.3.

## 7. Notes pour l'auteur du plan

1. **Aucune case à cocher n'existe nulle part dans ce dépôt** — `grep` sur
   `BS_AUTOCHECKBOX`, `BM_SETCHECK`, `BM_GETCHECK` ne rend rien. C'est du
   travail Win32 réellement neuf, pas une copie : ordre de tabulation, état
   initial, et surtout la règle de `ajout.rs` selon laquelle aucun contrôle
   n'est créé pendant le traitement d'un message — la case doit donc naître au
   démarrage avec les autres, comme les deux groupes existants.
2. **La fenêtre de vérification réutilise `ouverture` telle quelle** et
   n'ajoute qu'un écran. La budgéter comme le plus petit des deux lots
   Win32 — c'est le rapport qu'avait `revelation` face à `ajout`.
3. **Fixtures à migrer avant de toucher à `parse`.** Inventaire fait :
   - `wallet_window/ajout.rs` et `wallet_window/revelation.rs` utilisent
     `abandon ×11 + about`, qui **est** le vecteur officiel d'entropie nulle :
     rien à faire, ils restent verts.
   - `wallet_seed/mod.rs` définit `mots_valides_24()` comme
     `mots_valides_12()` **doublé** — ce n'est pas une phrase valide au sens
     de la somme de contrôle, et une dizaine d'appels en dépendent (lignes 447
     à 585). Les remplacer par un vrai vecteur 24 mots est le tout premier
     geste du jalon, avant même d'écrire le contrôle.
   - `un_nombre_de_mots_hors_douze_et_vingt_quatre_est_refuse` énumère 15, 18
     et 21 parmi les longueurs refusées : ce test change de sens et doit être
     réécrit, pas rafistolé.
4. **Scinder `InvalidMnemonic` touche `Error`**, qui est public. Vérifié :
   aucune branche de `match` hors de `wallet_seed/mod.rs` ne la nomme
   aujourd'hui. Le contrôle reste à refaire au moment du plan, la base ayant
   pu bouger.
5. **Découpage suggéré, à valider au moment du plan** — quatre tâches, chacune
   démontrable seule :
   1. Noyau : migration des fixtures, somme de contrôle, trois erreurs,
      longueurs 15/18/21.
   2. Noyau + CLI : `parse_sans_controle`, `--sans-controle`, la case à
      cocher et les trois messages de la fenêtre d'ajout.
   3. CLI : `verify-wallet-seed` au terminal, avec sa règle de code de sortie.
   4. Fenêtre de vérification, commande Tauri, bouton dans la page.
6. Ce jalon ne retire aucune commande, aucun indicateur, aucun message. La
   seule rupture de comportement voulue est le refus de phrases que la version
   précédente acceptait à tort — et le contournement de §4.3 existe pour les
   quelques cas où ce refus serait injuste.
