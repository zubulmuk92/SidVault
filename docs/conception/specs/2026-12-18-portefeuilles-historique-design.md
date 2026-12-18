# Remplacer la phrase d'un portefeuille sans jamais perdre l'ancienne

**Statut** : validée le 2026-12-18, implémentée (voir
`docs/conception/rapports/2026-12-18-portefeuilles-historique.md`).
**Périmètre** : `sidvault-core` (fichier des phrases, fonctionnalité `wallet-seed`),
`sidvault-cli` (nouvelle commande et fenêtre native), `sidvault-ui` (un bouton).
**Hors périmètre** : les métadonnées d'un portefeuille (réseau, chemin de
dérivation, xpub), qui touchent le format des entrées du coffre lui-même et
auront leur propre spécification.

## 1. Le besoin

Aujourd'hui, une phrase mnémonique enregistrée ne peut être ni corrigée ni
remplacée. On ne peut qu'en attacher une à un portefeuille qui n'en a pas
(l'écran de saisie de `reveal-wallet-seed --fenetre`). Deux cas réels restent
sans réponse :

- **la correction** : une phrase enregistrée avec une faute, ou avant la
  validation BIP-39 (les phrases déjà stockées ne sont jamais revalidées) ;
- **le remplacement** : le portefeuille a été migré vers une nouvelle phrase.

## 2. La contrainte qui décide de tout

**Remplacer une phrase la détruit définitivement.** Le fichier
`vault.walletseeds` est volontairement exclu de la rotation des sauvegardes
(`crates/sidvault-cli/src/paths.rs`) : disséminer des phrases dans un
historique de fichiers que personne n'audite serait un risque de plus. Un
remplacement fautif, ou fait sur le mauvais portefeuille, perdrait donc pour
toujours une phrase qui protège peut-être encore des fonds.

## 3. Les options examinées

| Option | Pour | Contre |
|---|---|---|
| A. Remplacer simplement | aucun changement de format | perte définitive au moindre faux pas |
| B. Exiger l'ancienne phrase avant de remplacer | aucun changement de format | rend la **correction** impossible : une phrase fausse ne se retape pas |
| **C. Garder l'ancienne phrase dans un historique** | rien n'est jamais perdu ; correction et remplacement possibles | change le contenu scellé d'un enregistrement |

**Choix : C**, retenu par le propriétaire du projet avec la sécurité comme
priorité.

## 4. Le format

### Ce qui ne change pas

Le fichier garde son magic `SVWALLET`, son préfixe, son découpage en
enregistrements (identifiant d'entrée, nonce, longueur, chiffré) et sa
liaison AEAD (`aad_pour` : identifiant du coffre, séparateur
`wallet-seed`, identifiant d'entrée). Un enregistrement reste scellé par la
clé du coffre, et l'agent n'a toujours aucun lecteur de ce fichier.

### Ce qui change : le clair d'un enregistrement

Aujourd'hui, le clair scellé est une liste CBOR de mots. Il devient une
structure CBOR :

```
{
  "v": 2,
  "courante": [mots…],
  "anciennes": [
    { "mots": [mots…], "remplacee_le": <millisecondes Unix> },
    …
  ]
}
```

- `anciennes` est ordonnée de la plus ancienne à la plus récente.
- **Lecture** : un clair qui est une liste CBOR est lu comme
  `{ v: 2, courante: liste, anciennes: [] }`. Tout fichier existant reste donc
  lisible, sans migration.
- **Écriture** : toujours la forme `v: 2`. Un enregistrement n'est réécrit dans
  la nouvelle forme que lorsqu'il change ; les autres gardent l'ancienne,
  lisible des deux versions.
- **Conséquence assumée** : une version antérieure de SidVault ne lit plus un
  enregistrement réécrit (erreur de désérialisation, jamais une lecture
  fausse). Le format n'est pas figé avant 1.0, et cette limite est écrite ici
  plutôt que découverte.

### Borne

Au plus **10** anciennes phrases par portefeuille. Au-delà, le remplacement
est **refusé** avec un message, jamais exécuté en supprimant la plus ancienne :
supprimer en silence la phrase la plus vieille reviendrait à l'option A, avec
un délai.

## 5. Les parcours

### `sidvault remplacer-graine <sélecteur> --fenetre`

1. Écran d'ouverture existant (`wallet_window::ouverture`) : mot de passe
   maître et fichier-clé.
2. Écran de saisie existant de `ajout` (contrôle BIP-39, contournement
   explicite `--sans-controle` pour les schémas non BIP-39), titré
   « Nouvelle phrase ».
3. Confirmation native qui nomme le portefeuille et dit que l'ancienne phrase
   est **conservée** dans l'historique.
4. Écriture : l'ancienne phrase passe dans `anciennes` avec l'horodatage, la
   nouvelle devient `courante`, puis écriture atomique du fichier.

Sans `--fenetre`, la même chose au terminal, comme `add-wallet`.

### Consulter une ancienne phrase

`reveal-wallet-seed --fenetre` gagne un sélecteur « Phrase actuelle /
ancienne du <date> » quand l'historique n'est pas vide. Mêmes protections que
pour la phrase actuelle : fenêtre native, rien dans le presse-papiers.

### `verify-wallet-seed`

Ne compare qu'à la phrase **courante**, et le dit. Vérifier contre l'historique
transformerait la commande en oracle sur plusieurs secrets à la fois.

### Application

Dans les Paramètres, à côté de « Révéler la phrase… » et « Vérifier… », un
bouton « Remplacer la phrase… » qui lance `sidvault remplacer-graine --fenetre`
pris à côté de la fenêtre, jamais dans le `PATH`. La page n'apprend que
l'issue (abouti ou non).

## 6. Ce qui ne change pas en sécurité

- Aucune phrase, ancienne ou courante, ne traverse le pipe de l'agent ni la
  fenêtre WebView2.
- Les messages restent des constantes : aucun mot, aucune position, aucun
  nombre de mots dans un titre, une erreur ou un journal.
- Tous les tampons de mots restent `Zeroizing`.
- Aucun code de sortie ne porte un verdict.

## 7. Tests prévus

- Lecture d'un ancien enregistrement (liste CBOR) : courante = la liste,
  historique vide.
- Remplacement : l'ancienne phrase apparaît dans `anciennes` avec son
  horodatage ; un remplacement suivant l'y empile dans l'ordre.
- Borne : le onzième remplacement est refusé et le fichier est inchangé.
- Un enregistrement non modifié est réécrit **à l'identique** (même clair,
  forme ancienne).
- Une version `v` inconnue est refusée, jamais lue comme une liste.
- `verify-wallet-seed` ne réussit pas contre une ancienne phrase.

## 8. Questions ouvertes pour la relecture

1. La borne de 10 anciennes phrases convient-elle ?
2. Faut-il un moyen de **supprimer** une ancienne phrase (par exemple après
   avoir vidé le portefeuille correspondant), avec une confirmation tapée ?
   Cette spécification n'en propose pas : l'historique ne fait que croître,
   dans sa borne.
