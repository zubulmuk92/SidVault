# Format de fichier `.svault` — spécification publique

**Statut :** normatif. **Version de format décrite :** 1 (`FORMAT_VERSION = 1`).

## 0. Pourquoi ce document existe

`docs/design.md` §12 engage le projet ainsi :

> Format de fichier documenté publiquement, accompagné d'un script de déchiffrement de référence autonome. Personne ne doit dépendre du binaire du projet pour récupérer ses propres mots de passe.

Ce document est la moitié « format documenté » de cet engagement ; `docs/reference-reader.py` en est la moitié « script autonome ». Les deux doivent suffire, à eux seuls, à écrire un lecteur indépendant capable d'ouvrir un vrai fichier `.svault` — sans lire une seule ligne du code Rust du projet.

**Autorité normative.** En cas de désaccord entre ce document et le code de `sidvault-core`, c'est le code qui a raison : ce texte a été rédigé et vérifié en le relisant, jamais l'inverse. Chaque affirmation ci-dessous (disposition binaire, calcul d'AAD, paramètres cryptographiques, formes CBOR) a été vérifiée soit par lecture directe du code source, soit en générant et en déchiffrant un fichier `.svault` réel avec une implémentation Python indépendante des bibliothèques Rust du projet (voir `docs/reference-reader.py`).

**Convention d'écriture.** Tous les entiers multi-octets sont **little-endian**. Les décalages (« offset ») sont exprimés en octets depuis le début de la structure considérée. « Réservé » signifie : doit valoir zéro à l'écriture, doit être vérifié nul à la lecture ; un fichier qui viole cette règle doit être rejeté, jamais toléré en silence.

---

## 1. Vue d'ensemble

Un fichier `.svault` est une suite d'octets sans alignement particulier, structurée ainsi, dans cet ordre exact et sans octet superflu à la fin :

```
┌──────────────────────────────────────────────┐
│ préfixe d'en-tête — 88 octets, en clair       │
├──────────────────────────────────────────────┤
│ enregistrement keyslot 0 — 128 octets         │
│ enregistrement keyslot 1 — 128 octets         │
│ ...                                           │
│ enregistrement keyslot (keyslot_count-1)      │
├──────────────────────────────────────────────┤
│ blob d'index chiffré — index_len octets       │
├──────────────────────────────────────────────┤
│ enregistrement d'entrée 0                     │
│ enregistrement d'entrée 1                     │
│ ...                                           │
│ enregistrement d'entrée (entry_count-1)       │
└──────────────────────────────────────────────┘
```

`header_len` (voir §2) désigne la fin du préfixe et des keyslots réunis, c'est-à-dire `88 + 128 × keyslot_count`. Le blob d'index commence exactement à `header_len` et s'étend sur `index_len` octets. Les enregistrements d'entrée suivent immédiatement, sans séparateur ni longueur de section globale : le lecteur doit en décoder exactement `entry_count`, consécutivement, et le dernier octet du dernier enregistrement doit être le dernier octet du fichier. Un seul octet en trop après cela invalide tout le fichier (§7).

---

## 2. Préfixe d'en-tête (88 octets, en clair)

| Offset | Taille | Champ | Contenu |
|---|---|---|---|
| 0 | 8 | `magic` | Constante `SIDVAULT` en ASCII : `53 49 44 56 41 55 4C 54` |
| 8 | 2 | `format_version` | `u16` LE. Valeur actuelle : `1`. Toute autre valeur doit être rejetée explicitement — il n'existe aucune négociation de version |
| 10 | 2 | `header_len` | `u16` LE. Doit valoir exactement `88 + 128 × keyslot_count` |
| 12 | 1 | `keyslot_count` | `u8`. Doit être compris entre `1` et `32` inclus (`MAX_KEYSLOTS = 32`) |
| 13 | 3 | *réservé* | doit être nul |
| 16 | 32 | `vault_id` | 256 bits aléatoires, tirés une fois à la création du coffre, immuables pour sa durée de vie |
| 48 | 24 | `index_nonce` | nonce XChaCha20-Poly1305 du blob d'index |
| 72 | 8 | `index_len` | `u64` LE. Longueur en octets du blob d'index chiffré (balise d'authentification comprise) |
| 80 | 4 | `entry_count` | `u32` LE. Nombre d'enregistrements d'entrée qui suivent le blob d'index |
| 84 | 4 | `generation` | `u32` LE. Compteur de génération, incrémenté à chaque sauvegarde. N'importe quelle valeur est valide — aucune borne n'est imposée à la lecture. Voir §6.3 et §12.1 |

**Le préfixe fait 88 octets, sans exception** (`HEADER_PREFIX_LEN = 88`) : un `vault_id` de 32 octets et un `index_nonce` de 24 octets ne tiennent pas dans un préfixe plus court une fois `magic`, `format_version`, `header_len`, `keyslot_count` et les réservés comptés. C'est la seule valeur qui fasse foi, y compris pour l'offset 84 (`generation`) : aucun coffre `.svault` conforme à cette spécification n'a jamais été distribué avec une disposition binaire différente, donc `FORMAT_VERSION` reste `1` sans qu'aucune migration ne soit due. Toute évolution future de la disposition binaire, une fois des coffres réels en circulation, exigera un incrément de version et une migration des coffres existants.

Immédiatement après l'octet 87 commencent les `keyslot_count` enregistrements de keyslot, 128 octets chacun, dans l'ordre où ils apparaissent dans le fichier (cet ordre n'a pas de signification autre que positionnelle : un lecteur doit tenter chaque keyslot du bon type, pas seulement le premier).

---

## 3. Enregistrement de keyslot (128 octets)

Un keyslot est une enveloppe indépendante de la **clé de coffre** (256 bits aléatoires, tirée une fois à la création, ne changeant jamais). Le mécanisme est calqué sur LUKS : changer de facteur de déverrouillage ne réécrit qu'un keyslot de 128 octets, jamais le reste du fichier.

| Offset (relatif au début du record) | Taille | Champ | Contenu |
|---|---|---|---|
| 0 | 1 | `kind` | `0` = mot de passe + fichier-clé (`PasswordKeyfile`), `1` = clé de récupération (`Recovery`), `2` = mot de passe + secret machine (`Machine`), `3` = mot de passe + réponse challenge-response d'un YubiKey (`PasswordYubikey`), `4` = secret scellé par Windows Hello (`Hello`, sans mot de passe, voir §3.2). Toute autre valeur est rejetée |
| 1 | 1 | `yubikey_device_slot` | Slot OTP du YubiKey interrogé (`1` ou `2`), **seulement pour `kind = PasswordYubikey`** ; doit valoir `0` pour tout autre `kind`. Même convention « zéro hors de propos » que `label_id` |
| 2 | 2 | *réservé* | doit être nul |
| 4 | 4 | `argon2_m_kib` | `u32` LE. Mémoire Argon2id en kibioctets. **Doit valoir `0` si `kind = Recovery` ou `Hello`** |
| 8 | 4 | `argon2_t` | `u32` LE. Nombre de passes Argon2id. **Doit valoir `0` si `kind = Recovery` ou `Hello`** |
| 12 | 4 | `argon2_p` | `u32` LE. Parallélisme Argon2id. **Doit valoir `0` si `kind = Recovery` ou `Hello`** |
| 16 | 32 | `salt` | sel propre à ce slot : sert de sel Argon2id (kinds `PasswordKeyfile`/`Machine`/`PasswordYubikey`) ou de sel HKDF (kinds `Recovery` et `Hello`). Pour `PasswordYubikey`, ce même sel est aussi le **défi** envoyé au périphérique (voir plus bas) |
| 48 | 24 | `nonce` | nonce XChaCha20-Poly1305 de l'enveloppe |
| 72 | 48 | `wrapped` | clé de coffre chiffrée : 32 octets de clé + 16 octets de balise Poly1305 |
| 120 | 8 | `label_id` | `u64` LE. Identifiant de machine, seulement pour `kind = Machine` ou `Hello` ; doit valoir `0` pour tout autre `kind` |

Pour un slot `Recovery` ou `Hello`, les trois champs Argon2 doivent être nuls : il n'y a pas de dérivation Argon2id sur ce chemin (§5.2). Un fichier où un tel slot porte des paramètres Argon2 non nuls, où un slot d'un type autre que `Machine` ou `Hello` porte un `label_id` non nul, ou où `yubikey_device_slot` est non nul hors de `kind = PasswordYubikey` (ou ne vaut ni `1` ni `2` quand `kind = PasswordYubikey`), est malformé et doit être rejeté.

**`label_id` n'est authentifié par aucun mécanisme cryptographique** — voir §12.2. C'est un indice, pas une garantie. `yubikey_device_slot`, à l'inverse, **est** couvert par l'AAD (il entre dans le préfixe de 72 octets, §6.2) : le falsifier casse l'authentification du keyslot plutôt que de simplement induire l'appelant en erreur.

### 3.1 `kind = PasswordYubikey` : le sel double comme défi challenge-response

`sidvault-core` ne parle à aucun périphérique — c'est l'appelant qui interroge le YubiKey et fournit la réponse HMAC-SHA1 (20 octets) obtenue. Le protocole est déterministe (même défi ⇒ même réponse), donc le **défi** envoyé au périphérique doit être stable entre deux déverrouillages : c'est le rôle que joue `salt`, déjà unique par slot et déjà stocké en clair dans l'enregistrement — aucun champ de format supplémentaire n'est nécessaire.

Conséquence directe pour un implémenteur : à la création d'un slot `PasswordYubikey`, le sel doit être choisi **avant** d'interroger le périphérique (pour connaître le défi à envoyer), donc avant l'appel qui dérive la clé d'enveloppe — contrairement aux autres `kind`, où le sel peut être tiré au moment même de la création. `sidvault-core` expose ce couple d'opérations séparément (`Keyslot::salt_for_new_slot` puis `Keyslot::create_with_salt`) précisément pour rendre cet ordre possible.

**Non implémenté à ce stade : la communication avec le périphérique.** Cette section documente uniquement la couche format/crypto — comment la réponse HMAC-SHA1 s'intègre à la dérivation de clé et au fichier `.svault`. Aucun code de ce dépôt ne parle encore à un YubiKey physique (voir `docs/design.md`).

### 3.2 `kind = Hello` : un secret aléatoire, sans mot de passe

La clé d'enveloppe est `HKDF-SHA256(ikm = secret, salt = salt, info = "sidvault-hello-v1")`, 32 octets, où `secret` est un tirage CSPRNG de 32 octets fait à l'activation de l'option. L'étiquette diffère de celle de la récupération (`sidvault-recovery-v1`) : un même secret ne peut pas ouvrir un slot de l'autre type.

Le secret n'est **pas** dans le fichier `.svault`. L'agent le garde dans un fichier distinct, `hello.bin`, chiffré par une clé RSA du fournisseur Windows Hello de la machine (`docs/design.md` §4.3). `label_id` relie le slot à ce fichier ; comme pour `Machine`, il est hors AAD (§12.2), ce qui ne permet que d'empêcher une désactivation propre, jamais d'ouvrir le slot. Un coffre peut porter plusieurs slots `Hello` (un par machine). Ils ne comptent pas comme porte de secours : la règle « au moins un `PasswordKeyfile` ou `Recovery` » est inchangée.

---

## 4. Blob d'index chiffré

Situé à l'offset `header_len`, sur `index_len` octets. C'est un texte chiffré XChaCha20-Poly1305 (clé = clé de coffre, nonce = `index_nonce` de l'en-tête, AAD = `AAD_CORE`, voir §6) dont le clair, une fois déchiffré, est le CBOR d'un `Vec<EntryMeta>` — un tableau des métadonnées de **toutes** les entrées du coffre (§8.2). L'index est déchiffré en bloc à l'ouverture : c'est ce qui permet la recherche instantanée sans toucher aux secrets individuels.

Cas particulier : un coffre sans aucune entrée a `index_len = 0` **et** `entry_count = 0` — l'index vide n'est alors pas un texte chiffré du tout (pas de balise, pas de nonce consommé). Si `index_len > 0`, il doit faire au moins 16 octets (`TAG_LEN`, la taille de la balise Poly1305) : aucun texte chiffré AEAD valide ne peut être plus court.

---

## 5. Dérivation des clés

### 5.1 Argon2id — clé « maîtresse » de dérivation

Utilisée pour les keyslots de type `PasswordKeyfile` et `Machine`.

| Paramètre | Valeur |
|---|---|
| Variante | **Argon2id** (hybride) — jamais Argon2i ni Argon2d |
| Version | **0x13** (décimal 19, la version courante de la RFC 9106) |
| Longueur de sortie | **32 octets** |
| Mot de passe (`password`) | le mot de passe maître, octets UTF-8 bruts, tels que saisis |
| Sel (`salt`) | les 32 octets `salt` du keyslot (offset 16 du record) |
| **Secret / poivre** (`secret`, paramètre Argon2 dédié — **pas** l'associated data) | pour `PasswordKeyfile` : le contenu brut du fichier-clé. Pour `Machine` : le secret non exportable descellé par le TPM. **Ce n'est jamais concaténé au mot de passe ni mélangé au sel** : c'est le paramètre `secret` natif d'Argon2, exactement l'usage prévu par la spécification Argon2 pour un poivre. Le code Rust utilise `Argon2::new_with_secret(..)` (crate `argon2`) précisément pour cela |
| `m_cost`, `t_cost`, `p_cost` | lus depuis les champs `argon2_m_kib`, `argon2_t`, `argon2_p` de **ce** keyslot |
| Bornes qu'un lecteur conforme doit imposer | `m_kib` ∈ [8192, 4194304] (8 Mio à 4 Gio), `t` ∈ [1, 16], `p` ∈ [1, 16]. Un fichier hors bornes est rejeté — c'est ce qui empêche un en-tête trafiqué de provoquer une allocation démesurée |

**Ce que `secret` est, indépendamment de tout langage.** Le fichier-clé (ou le secret machine) n'est pas concaténé au mot de passe : il occupe le paramètre `K` d'Argon2 tel que défini par la [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106.html) §3.1 (« Secret value K is OPTIONAL. If used, it MUST have a length not greater than 2^32-1 bytes »), et il est incorporé au hachage initial `H_0` aux côtés du mot de passe `P` et du sel `S` par la formule de la RFC 9106 §3.2 :

```
H_0 = H^(64)( LE32(p) || LE32(T) || LE32(m) || LE32(t) || LE32(v) || LE32(y)
            || LE32(length(P)) || P
            || LE32(length(S)) || S
            || LE32(length(K)) || K
            || LE32(length(X)) || X )
```

C'est un fait vérifiable dans le texte de la RFC lui-même, pas une particularité de l'implémentation Rust de ce projet : n'importe quel réimplémenteur, dans n'importe quel langage, doit trouver — ou vérifier — une liaison Argon2id qui expose réellement `K` en tant que tel, distinct de `P` et de `S`. Une liaison qui ne propose que « mot de passe + sel + coûts » ne peut pas produire ce format, quel que soit l'ordre dans lequel on lui soumet ses arguments.

**L'obstacle pratique.** La plupart des liaisons Argon2 de haut niveau, dans la plupart des langages, n'exposent que mot de passe, sel et paramètres de coût — jamais `K` — parce que la majorité des usages d'Argon2 (hachage de mot de passe simple) n'en ont pas besoin. Atteindre `K` exige donc typiquement un point d'entrée plus bas niveau que l'API « courante » de la bibliothèque choisie.

À titre d'illustration, pas de spécification : en Python, l'API publique haut niveau d'`argon2-cffi` (`argon2.low_level.hash_secret_raw`) n'expose pas `K` non plus. Il faut passer par ses liaisons cffi bas niveau — `argon2.low_level.ffi` et `argon2.low_level.lib`, publiquement exposées par le paquet à cet effet — pour construire soi-même un contexte Argon2 C :

- déclarer le type cffi avec le mot `struct` et l'astérisque, exactement `"struct Argon2_Context *"` (`"Argon2_Context *"` seul échoue avec `ffi.error: undefined type name`) ;
- peupler ses champs `pwd`/`pwdlen`, `salt`/`saltlen`, **`secret`/`secretlen`** (c'est `K`), `t_cost`, `m_cost`, `lanes`, `threads`, `version` (constante `lib.ARGON2_VERSION_13`) et `flags` (constante `lib.ARGON2_DEFAULT_FLAGS`) ;
- appeler `lib.argon2_ctx(ctx, lib.Argon2_id)` et vérifier que le code retourné vaut `lib.ARGON2_OK`.

Un bon garde-fou, indépendant de la lecture de tout script tiers : appeler cette construction avec `secret` vide et vérifier qu'elle produit exactement la même sortie que `hash_secret_raw()` pour les mêmes mot de passe, sel et coûts — un `K` vide doit être équivalent à l'absence de `K`.

`docs/reference-reader.py` (fonction `argon2id_raw`) met en œuvre cette construction de bout en bout et a été vérifié bit à bit contre la sortie du code Rust pour des vecteurs identiques ; consultez-le une fois le principe ci-dessus compris, comme confirmation d'une implémentation indépendante — pas comme seule source de ces noms d'API.

### 5.2 HKDF-SHA256 — keyslot de récupération

Utilisée uniquement pour le keyslot de type `Recovery`. La clé de récupération porte déjà 256 bits d'entropie ; un KDF coûteux (Argon2id) n'apporterait rien et coûterait de la latence pour rien.

| Paramètre | Valeur |
|---|---|
| Construction | HKDF-SHA256 complet : extraction puis expansion (RFC 5869) |
| IKM (matériau d'entrée) | les 32 octets bruts de la clé de récupération (celle imprimée sur le kit papier, décodée — §9.2) |
| `salt` (paramètre d'extraction HKDF) | les 32 octets `salt` de **ce** keyslot (même champ, même offset 16, que pour Argon2 — réutilisé ici comme sel HKDF) |
| `info` (paramètre d'expansion HKDF) | la chaîne ASCII littérale **`sidvault-recovery-v1`** (21 octets, sans terminateur nul) |
| Longueur de sortie | **32 octets** |

Le suffixe `-v1` de `info` est un identifiant de version de *dérivation*, indépendant du `format_version` de l'en-tête : il permettrait de faire évoluer cette dérivation précise sans ambiguïté dans un format ultérieur.

### 5.3 Ouverture d'un keyslot, dans tous les cas

Que la clé d'enveloppe (32 octets) provienne d'Argon2id ou de HKDF-SHA256, l'étape finale est identique : elle sert de **clé** à une opération XChaCha20-Poly1305 qui *déchiffre* le champ `wrapped` (48 octets = 32 octets de clé de coffre + 16 octets de balise) du keyslot, avec :

- **nonce** = les 24 octets `nonce` de ce keyslot (offset 48 du record) ;
- **AAD** = voir §6.

Le succès de cette authentification restitue les 32 octets de la **clé de coffre**, utilisée ensuite directement (sans dérivation supplémentaire) pour ouvrir l'index et chaque entrée.

### 5.4 XChaCha20-Poly1305 — chiffrement utilisé partout ailleurs

Seule primitive de chiffrement authentifié du format, pour les trois opérations : enveloppe de keyslot, index, corps d'entrée.

- **Clé** : 256 bits.
- **Nonce** : **24 octets** (192 bits) — c'est la variante « X » à nonce étendu de ChaCha20-Poly1305 (construction standardisée dans `draft-irtf-cfrg-xchacha`) : dérivation d'une sous-clé par HChaCha20 à partir de la clé et des 16 premiers octets du nonce, puis ChaCha20-Poly1305 IETF standard avec cette sous-clé et un nonce de 12 octets formé de 4 octets nuls suivis des 8 derniers octets du nonce original. C'est la même construction dans libsodium (`crypto_aead_xchacha20poly1305_ietf`), dans la crate Rust `chacha20poly1305`, et dans PyCryptodome (`ChaCha20_Poly1305.new(key=…, nonce=…)` avec un nonce de 24 octets). **Attention** : la bibliothèque Python `cryptography` (PyCA) n'implémente **pas** cette variante — son `ChaCha20Poly1305` n'accepte qu'un nonce de 12 octets. C'est pourquoi `docs/reference-reader.py` utilise PyCryptodome pour cette opération.
- **Nonces tirés aléatoirement**, jamais par compteur : l'espace de 192 bits rend une collision par hasard négligeable en pratique, ce qui supprime toute la classe de bugs liée à la gestion d'un compteur de nonce persistant.
- **Sortie** : le texte chiffré retourné par une opération de scellement fait toujours `len(clair) + 16` octets — la balise Poly1305 de 16 octets (`TAG_LEN`) est **ajoutée à la fin**. Partout où ce document dit « texte chiffré » ou `ciphertext`, il s'agit de ce bloc combiné texte-chiffré+balise.

---

## 6. Données associées (AAD) des trois opérations AEAD

C'est le point le plus facile à faire échouer silencieusement pour un réimplémenteur : une AAD légèrement fausse produit un échec d'authentification systématique, sans autre indice.

### 6.1 `AAD_CORE` (42 octets)

```
AAD_CORE = magic(8) ‖ format_version(2, LE) ‖ vault_id(32)
```

C'est-à-dire, en offsets de l'en-tête : **octets `0..10` concaténés aux octets `16..48`**. Notez ce qui est **exclu**, délibérément : `header_len` (offset 10-11), `keyslot_count` (offset 12), les octets réservés (13-15), `index_nonce`, `index_len`, `entry_count` **et `generation`** (offset 84-87). Ces champs sont purement structurels : les falsifier produit une erreur d'analyse (longueur incohérente) ou un échec d'authentification en aval (mauvais nonce, mauvaise longueur d'index), **jamais** un affaiblissement cryptographique. Cette exclusion est ce qui permet d'ajouter ou de retirer un keyslot, ou de faire grandir l'index et l'ensemble des entrées, **sans avoir à rechiffrer quoi que ce soit d'autre** : `AAD_CORE` ne change jamais tant que `vault_id` ne change pas, c'est-à-dire jamais après la création du coffre.

`generation` fait exception aux autres champs structurels exclus d'`AAD_CORE` en ceci qu'il **est** lié à une opération AEAD — mais à celle de l'index seulement, via `AAD_index` (§6.3), jamais à `AAD_CORE` lui-même ni à l'AAD d'un corps d'entrée (§6.4). Voir §12.1 pour ce que cette liaison apporte et pourquoi elle est placée là plutôt qu'ailleurs.

### 6.2 AAD d'un keyslot

```
AAD_keyslot = AAD_CORE ‖ octets[0..72] du record de CE keyslot
```

Soit `AAD_CORE` suivi de `kind`, des trois paramètres Argon2, du `salt` et du `nonce` du keyslot (tout ce qui précède `wrapped` dans le record). **Explicitement exclus** : `wrapped` lui-même (c'est le texte chiffré, pas l'AAD) et `label_id` (octets 120-127, hors du préfixe de 72 octets — voir §12.2).

Lier `kind` et les paramètres Argon2 au texte chiffré est la propriété de sécurité centrale de ce mécanisme : **on ne peut pas affaiblir les paramètres de dérivation d'un coffre volé.** Réduire `argon2_m_kib` dans le fichier pour tenter une attaque hors ligne moins coûteuse change l'AAD, donc casse l'authentification du keyslot — le fichier devient inouvrable plutôt que vulnérable.

### 6.3 AAD de l'index

```
AAD_index = AAD_CORE ‖ generation(4, LE)
```

Les 42 octets d'`AAD_CORE`, suivis des 4 octets de `generation` (offset 84 de l'en-tête) en little-endian — 46 octets au total.

**Pourquoi ici et nulle part ailleurs.** L'index est de toute façon entièrement rescellé à chaque sauvegarde du coffre (§4, §11) : y lier `generation` ne coûte rien de plus, puisqu'un nouveau nonce d'index est de toute façon tiré à chaque sauvegarde. Lier `generation` à `AAD_CORE` à la place — pour que la liaison s'applique aussi aux corps d'entrées via §6.4 — forcerait un **rechiffrement de chaque entrée à chaque sauvegarde**, y compris celles dont le contenu n'a pas changé : cela détruirait la stabilité binaire des enregistrements d'entrée inchangés que le corpus de compatibilité de format (Annexe B) vérifie, et transformerait le coût d'une sauvegarde d'un ordre proportionnel à ce qui a changé en un ordre proportionnel à la taille totale du coffre. C'est une asymétrie délibérée, pas un oubli : voir §12.1 pour la propriété de sécurité qu'elle rend possible malgré tout.

### 6.4 AAD d'un corps d'entrée

```
AAD_entry = AAD_CORE ‖ id (16 octets de l'EntryId de cette entrée)
```

Lier l'identifiant de l'entrée à son propre corps chiffré empêche d'échanger deux corps d'entrées dans le fichier pour substituer un secret à un autre : sans cette liaison, deux entrées chiffrées sous la même clé de coffre auraient des textes chiffrés interchangeables sans que l'authentification s'en aperçoive.

**`generation` en est absent, délibérément** — voir la justification à la fin de §6.3. Une entrée dont le contenu n'a pas changé produit donc l'**exact même enregistrement binaire** (mêmes `id`, `nonce`, `ciphertext`) d'une sauvegarde à l'autre, même quand la génération du coffre a progressé entre les deux.

---

## 7. Enregistrements d'entrée

Situés immédiatement après le blob d'index, au nombre exact de `entry_count`, consécutifs, sans longueur de section globale ni séparateur.

| Offset (relatif au début du record) | Taille | Champ |
|---|---|---|
| 0 | 16 | `id` — les 16 octets bruts de l'`EntryId` |
| 16 | 24 | `nonce` — nonce XChaCha20-Poly1305 propre à ce corps |
| 40 | 4 | `ciphertext_len` — `u32` LE |
| 44 | `ciphertext_len` | `ciphertext` — texte chiffré XChaCha20-Poly1305, balise comprise |

Un enregistrement fait donc `44 + ciphertext_len` octets. Le clair, une fois le texte chiffré ouvert (clé = clé de coffre, AAD = `AAD_entry` de §6.4), est le CBOR d'un `EntrySecret` (§8.3).

**Attention, deux sérialisations distinctes du même `EntryId` coexistent dans ce format.** Le champ `id` ci-dessus, sur disque, est constitué de 16 octets bruts. Le même `EntryId` réapparaît dans l'index, en tant que clé `id` d'`EntryMeta` (§8.1 règle 6, §8.2) — mais là, sous forme d'un tableau CBOR de 16 entiers, jamais d'une chaîne d'octets. Ce ne sont pas deux formats concurrents entre lesquels choisir : chacun s'applique strictement au contexte où il est décrit (disque ici, CBOR en §8.2), et un lecteur conforme doit implémenter les deux séparément.

**Règles qu'un lecteur conforme doit appliquer :**

- `ciphertext_len` doit être **≥ 16** (`TAG_LEN`, aucun texte chiffré AEAD valide n'est plus court) et **≤ 1 048 576** (1 Mio, `MAX_ENTRY_CIPHERTEXT_LEN`) ;
- exactement `entry_count` enregistrements doivent être présents, ni plus ni moins — un compte différent du réel est une erreur, y compris `0` annoncé alors que des octets suivent ;
- une fois les `entry_count` enregistrements consommés, **il ne doit rester aucun octet** dans le fichier. Un seul octet résiduel invalide le fichier entier (`Error::Malformed`) : un fichier plus long que ce que son en-tête et ses enregistrements décrivent est incohérent, jamais toléré comme un ajout bénin.

---

## 8. Schémas CBOR

C'est la partie la plus facile à mal deviner, car elle dépend directement de choix internes de la bibliothèque `ciborium` (v0.2) combinée à `serde` — rien de tout cela n'est visible depuis la disposition binaire seule. Vérifié en générant et en inspectant octet par octet la sortie réelle du code.

### 8.1 Règles générales de `ciborium` + `serde` à connaître absolument

1. **Une structure à champs nommés sérialise comme une *map* CBOR** (type majeur 5), dont les clés sont des **chaînes de texte UTF-8 égales aux noms de champs Rust, tels quels** (aucun renommage, aucune conversion de casse — aucune de ces structures n'utilise `#[serde(rename...)]`), **dans l'ordre de déclaration du champ dans le `struct`**. Un lecteur doit indexer par nom de clé, jamais par position.
2. **Un champ `Option<T>` est toujours présent dans la map**, jamais omis. `None` sérialise en `null` CBOR (type majeur 7, valeur simple 22). `Some(x)` sérialise **directement en la valeur de `x`**, sans enveloppe.
3. **Une variante d'énumération sans donnée (« unit variant ») sérialise en une simple chaîne de texte CBOR égale au nom de la variante**, tel quel (ex. `EntryKind::Login` → la chaîne de texte `"Login"`). C'est la représentation « externally tagged » par défaut de `serde` appliquée à une variante sans champ.
4. **`Vec<T>` sérialise comme un tableau CBOR** (type majeur 4) de ses éléments, dans l'ordre.
5. **Piège : `Vec<u8>` n'est PAS spécialisé en chaîne d'octets CBOR** (type majeur 2). Sans l'enveloppe `serde_bytes` (non utilisée ici), `serde` traite `Vec<u8>` comme n'importe quel `Vec<T>` : il sérialise en un **tableau CBOR d'entiers**, un par octet (chacun 0..255). C'est le cas de `TotpConfig.secret`.
6. **De même, `EntryId` — un `struct EntryId([u8; 16])` — sérialise en un tableau CBOR de 16 entiers**, pas en une chaîne d'octets de 16 octets. Un `struct` « newtype » à un seul champ non nommé se sérialise de façon transparente (`serialize_newtype_struct` retombe sur la sérialisation de son contenu), et ce contenu est un tableau Rust `[u8; 16]`, qui suit la règle 4/5 ci-dessus. **Ceci ne concerne que l'`id` à l'intérieur de l'index (`EntryMeta.id`, §8.2)** : le même `EntryId`, sur disque dans l'enregistrement d'entrée (§7), est 16 octets bruts — voir la mise en garde de §7.
7. Les entiers (`u8`, `u32`, `u64`, `i64`) sérialisent en entiers CBOR (type majeur 0 si non négatif, type majeur 1 si négatif), sous forme canonique de longueur minimale.
8. Les `String` sérialisent en chaînes de texte CBOR UTF-8 (type majeur 3).

### 8.2 Clair de l'index : `Vec<EntryMeta>`

Un tableau CBOR nu (type majeur 4) de `entry_count` maps `EntryMeta`, sans enveloppe. Pour un coffre vide : l'unique octet `0x80` (tableau vide).

**`EntryMeta`** — map de 9 clés, dans cet ordre :

| Clé | Type Rust | Représentation CBOR |
|---|---|---|
| `id` | `EntryId` (`[u8; 16]`) | tableau de 16 entiers 0..255 (règle 6) |
| `kind` | `EntryKind` | texte : `"Login"` ou `"SecureNote"` |
| `title` | `String` | texte |
| `urls` | `Vec<String>` | tableau de textes |
| `username` | `Option<String>` | texte, ou `null` |
| `folder` | `Option<String>` | texte, ou `null` |
| `tags` | `Vec<String>` | tableau de textes |
| `created_at` | `i64` (ms Unix) | entier |
| `updated_at` | `i64` (ms Unix) | entier |

### 8.3 Clair d'un corps d'entrée : `EntrySecret`

Map de 3 clés, dans cet ordre :

| Clé | Type Rust | Représentation CBOR |
|---|---|---|
| `password` | `Option<String>` | texte, ou `null` |
| `note` | `Option<String>` | texte, ou `null` |
| `totp` | `Option<TotpConfig>` | map `TotpConfig` (ci-dessous), ou `null` |

**`TotpConfig`** — map de 4 clés, dans cet ordre :

| Clé | Type Rust | Représentation CBOR |
|---|---|---|
| `secret` | `Vec<u8>` | tableau d'entiers 0..255 — **pas** une chaîne d'octets CBOR (règle 5) |
| `digits` | `u8` | entier (6 ou 8 en pratique) |
| `period_secs` | `u32` | entier (30 en pratique) |
| `algorithm` | `TotpAlgorithm` | texte : `"Sha1"`, `"Sha256"` ou `"Sha512"` |

### 8.4 Exemple vérifié

Pour concrétiser, voici la forme CBOR réelle produite par `ciborium::into_writer` sur un `EntryMeta` réel — `{id: 4bb71b684680a902f40d8d2bfd399b10 (hex), kind: Login, title: "Banque", urls: ["https://banque.example"], username: Some("chris"), folder: None, tags: ["important"], created_at: 1700000000000, updated_at: 1700000000000}` —, entièrement décodée élément par élément :

```
a9                                            map(9)
  62 6964                                       texte(2) "id"
  90                                             tableau(16)
    18 4b 18 b7 18 1b 18 68 18 46 18 80 18 a9      uint8 × 7
    02 18 f4 0d 18 8d 18 2b 18 fd 18 39 18 9b 10   uint8/uint × 9
  64 6b696e64                                   texte(4) "kind"
  65 4c6f67696e                                 texte(5) "Login"
  65 7469746c65                                 texte(5) "title"
  66 42616e677565                               texte(6) "Banque"
  64 75726c73                                   texte(4) "urls"
  81                                             tableau(1)
    76 68747470733a2f2f62616e7175652e6578616d706c65  texte(22) "https://banque.example"
  68 757365726e616d65                           texte(8) "username"
  65 6368726973                                 texte(5) "chris"
  66 666f6c646572                               texte(6) "folder"
  f6                                             null
  64 74616773                                   texte(4) "tags"
  81                                             tableau(1)
    69 696d706f7274616e74                         texte(9) "important"
  6a 637265617465645f6174                       texte(10) "created_at"
  1b 0000018bcfe56800                           uint64 (1 700 000 000 000)
  6a 757064617465645f6174                       texte(10) "updated_at"
  1b 0000018bcfe56800                           uint64 (1 700 000 000 000)
```

Points à vérifier impérativement dans sa propre implémentation face à ce même exemple : la clé `id` porte un **tableau de 16 entiers**, pas une chaîne d'octets (règle 6) ; la clé `kind` porte la **valeur texte** `"Login"`, jamais un entier ni une map imbriquée (règle 3) ; `folder` (absent ici) est bien présent dans la map avec la valeur `null`, et non omis (règle 2).

---

## 9. Clé de récupération : encodage imprimé

La clé de récupération (256 bits aléatoires, générée une fois, jamais stockée numériquement par l'application après impression) est présentée à l'utilisateur sous une forme texte destinée à être recopiée à la main.

### 9.1 Construction

1. **Charge utile** = clé (32 octets) ‖ **empreinte** (3 octets) = 35 octets. L'empreinte est les 3 premiers octets de SHA-256(clé) — un contrôle anti-faute-de-frappe, pas un sel ni une signature.
2. **Encodage Base32** de ces 35 octets, avec l'**alphabet standard RFC 4648** (`A-Z`, `2-7`) et **sans caractère de remplissage** (`data_encoding::BASE32_NOPAD` côté Rust ; `base64.b32decode`/`b32encode` côté Python utilisent le même alphabet). 35 octets × 8 bits = 280 bits = exactement 56 quintettes Base32 : **aucun remplissage n'est jamais nécessaire**, l'arithmétique tombe juste.
3. **Présentation groupée** : les 56 caractères sont découpés en **8 groupes de 7**, joints par des tirets `-`. Exemple réel (généré et vérifié dans ce travail) : `VOYW57N-CZG4ZP4-SX6FZSS-LW3XHMJ-EQV2YQF-YHX4YKK-2BO5RKV-E73HBEP`.

### 9.2 Ce qu'un analyseur doit accepter (et rejeter)

L'analyse tolère la saisie manuelle imparfaite, mais jamais une saisie erronée :

1. Retirer tous les espaces blancs et tous les tirets de la saisie.
2. Mettre en majuscules (la saisie en minuscules est acceptée).
3. Le résultat doit faire **exactement 56 caractères**, tous dans l'alphabet Base32 standard — sinon, rejeter.
4. Décoder en Base32 (alphabet standard, sans remplissage) : le résultat doit faire **exactement 35 octets** — sinon, rejeter.
5. Séparer en clé (32 premiers octets) et empreinte fournie (3 derniers octets).
6. Recalculer SHA-256(clé) et comparer ses 3 premiers octets à l'empreinte fournie. **Toute différence — même d'un octet — doit être rejetée** comme clé de récupération malformée. Ne jamais tronquer, arrondir ou deviner : une faute de frappe non détectée conduirait à dériver silencieusement une mauvaise clé d'enveloppe, qui ne fera qu'échouer plus tard à l'authentification AEAD sans que l'utilisateur comprenne pourquoi.

---

## 10. Règles de validation qu'un lecteur conforme doit appliquer

Récapitulatif de toutes les vérifications, dans un ordre raisonnable de mise en œuvre. Le fichier peut avoir été entièrement fabriqué par un attaquant : chaque longueur déclarée doit être bornée **avant** toute allocation, et l'absence de panique face à n'importe quelle suite d'octets est une exigence, pas un confort.

1. Le fichier doit faire au moins 88 octets.
2. `magic` doit valoir exactement `SIDVAULT`.
3. `format_version` doit valoir exactement `1`.
4. Les 3 octets réservés à l'offset 13 doivent être nuls. Les 4 octets à l'offset 84 (`generation`) ne sont **pas** réservés : n'importe quelle valeur `u32` y est acceptée, sans borne.
5. `keyslot_count` doit être dans `[1, 32]` — zéro keyslot rend le coffre définitivement inouvrable, c'est une erreur, pas un cas nominal.
6. `header_len` doit valoir exactement `88 + 128 × keyslot_count`.
7. Le fichier doit faire au moins `header_len` octets.
8. Pour chaque keyslot : les 2 octets réservés à l'offset 2 du record doivent être nuls ; `kind` doit être `0`, `1`, `2`, `3` ou `4` ; si `kind = 1` (Recovery) ou `4` (Hello), `argon2_m_kib`/`argon2_t`/`argon2_p` doivent être nuls ; sinon, ils doivent respecter les bornes du §5.1 ; `label_id` doit être nul sauf si `kind = 2` (Machine) ou `4` (Hello) ; `yubikey_device_slot` (offset 1) doit être nul sauf si `kind = 3` (PasswordYubikey), auquel cas il doit valoir `1` ou `2`.
9. `index_len` doit être ≤ 64 Mio (`MAX_INDEX_LEN`).
10. `entry_count` doit être ≤ 100 000 (`MAX_ENTRY_COUNT`).
11. Si `index_len = 0`, alors `entry_count` doit aussi valoir `0` — un index vide ne peut décrire que zéro entrée. Si `index_len > 0`, il doit être ≥ 16 (`TAG_LEN`).
12. `header_len + index_len` ne doit pas dépasser la taille du fichier.
13. Chaque enregistrement d'entrée doit annoncer un `ciphertext_len` dans `[16, 1048576]`, et le fichier doit contenir assez d'octets pour le porter.
14. Après lecture d'exactement `entry_count` enregistrements d'entrée, il ne doit rester **aucun** octet dans le fichier.
15. **Après déverrouillage** (déchiffrement réussi de l'index) : l'ensemble des identifiants d'entrée présents dans l'index doit correspondre **exactement** à l'ensemble des identifiants portés par les enregistrements sur disque — même cardinal, aucun doublon d'un côté ou de l'autre, aucun identifiant présent dans l'un et absent de l'autre. Cette vérification est nécessaire **en plus** de l'authentification AEAD : un fichier portant deux enregistrements du même identifiant produirait, en les indexant naïvement par id dans une table associative, une déduplication silencieuse qui masquerait l'incohérence. Toute divergence doit rejeter le coffre.
16. Toute opération d'ouverture AEAD (déverrouillage d'un keyslot, ouverture de l'index, ouverture d'un corps d'entrée) qui échoue l'authentification doit être traitée comme un échec — sans tenter de distinguer une clé incorrecte d'une falsification, ce que l'algorithme ne permet de toute façon pas de distinguer.

---

## 11. Pourquoi le format est ainsi (rationale succinct)

- **Keyslots façon LUKS.** Une seule clé de coffre aléatoire, enveloppée plusieurs fois. Changer de mot de passe, ajouter une machine ou générer une clé de récupération ne réécrit qu'un enregistrement de 128 octets — jamais l'index ni les entrées.
- **`AAD_CORE` exclut délibérément les champs structurels** (`header_len`, `keyslot_count`, `index_len`, `entry_count`, `generation`). Les falsifier ne peut produire qu'une erreur d'analyse ou un échec d'authentification en aval, jamais un affaiblissement cryptographique — et c'est précisément ce qui permet d'ajouter un keyslot, ou de faire grandir l'index et l'ensemble des entrées, sans rechiffrer le reste du fichier. `generation` fait toutefois exception en ceci qu'il est lié à l'AAD de l'index spécifiquement (§6.3), jamais à celle des corps d'entrées : c'est ce qui rend un retour en arrière accidentel, ou provoqué par un malware qui l'ignore, détectable côté application (§12.1) sans imposer de rechiffrer chaque entrée à chaque sauvegarde — pas un retour en arrière orchestré par un attaquant qui contrôle le fichier.
- **L'AAD d'un keyslot couvre ses propres paramètres Argon2.** On ne peut pas affaiblir la dérivation d'un coffre volé en modifiant ses paramètres dans le fichier : cela casse l'authentification de ce keyslot précis, plutôt que de rendre l'attaque hors ligne moins coûteuse.
- **L'AAD d'un corps d'entrée inclut son propre identifiant.** Cela empêche d'échanger deux corps chiffrés dans le fichier pour substituer un secret à un autre, alors que les deux sont chiffrés sous la même clé de coffre.
- **Index en un seul bloc, corps d'entrées chiffrés individuellement.** La recherche instantanée dans les métadonnées exige de déchiffrer l'index en bloc à l'ouverture. Les secrets eux-mêmes (mots de passe, notes, TOTP) restent chiffrés jusqu'à la demande explicite, et sont effacés de la mémoire aussitôt après.
- **XChaCha20-Poly1305 partout**, plutôt qu'AES-GCM : un nonce de 192 bits rend le tirage aléatoire du nonce sûr en pratique à chaque opération, sans jamais avoir à maintenir un compteur persistant — toute une classe de bugs de réutilisation de nonce disparaît par construction.
- **HKDF-SHA256, pas Argon2id, pour la clé de récupération.** Elle porte déjà 256 bits d'entropie aléatoire ; un KDF coûteux en mémoire n'ajouterait que de la latence, sans bénéfice de sécurité mesurable.

---

## 12. Ce que ce format ne fournit **pas**

Une spécification qui tairait ses propres limites induirait en erreur. Deux d'entre elles doivent être connues de quiconque réimplémente ou audite ce format :

### 12.1 Le compteur de génération rend le retour en arrière (« rollback ») détectable dans les cas non malveillants — il n'est pas une défense contre un attaquant qui contrôle le fichier

`AAD_CORE` ne fixe que `magic`, `format_version` et `vault_id` — trois valeurs qui ne changent jamais après la création du coffre. Il ne lie ni un keyslot, ni l'index, ni un corps d'entrée à « l'état courant » du coffre dans son ensemble.

Le champ `generation` (offset 84, §2) existe précisément pour combler une partie de ce manque : un `u32` incrémenté (`saturating_add(1)`, jamais un compteur enveloppant à `0`) à chaque sauvegarde, et lié à l'AAD de l'index (§6.3). Une version antérieure du fichier — restaurée par erreur, ou substituée par un attaquant capable d'écrire le fichier du coffre — porte donc un `generation` strictement inférieur à la dernière valeur légitimement produite par ce même coffre.

**Ce que cela ne fait toujours pas : détecter, à lui seul, un attaquant qui contrôle l'écriture du fichier.** Le compteur vit *dans* le fichier. Un attaquant qui réécrit le fichier réécrit aussi son `generation` : rien dans le format lui-même ne l'empêche de resservir un ancien fichier — index, entrées et `generation` compris — parfaitement intact et parfaitement authentifié. Une détection réelle comparerait cette `generation` à un état conservé ailleurs, mais sur Windows 11 aucun état de ce genre n'est accessible à un processus tournant avec les seuls droits utilisateur et résistant à ce même attaquant : ni compteur monotone du TPM exposé par une commande NV documentée, ni primitive de compteur sur `NCryptCreatePersistedKey` (Platform Crypto Provider), ni détournement de l'anti-hammering de Windows Hello, qui est un verrou d'authentification interne et non un compteur applicatif — voir `docs/design.md` §4.6 pour le détail de cette recherche. Un fichier, une valeur de registre ou un secret protégé par DPAPI que `sidvault-agent` garderait à côté du coffre serait écrit avec exactement les mêmes droits que le coffre lui-même : l'attaquant qui restaure une ancienne version du fichier restaure tout aussi facilement cet état, puisque c'est précisément l'attaquant que ce compteur viserait à arrêter. Ce mécanisme applicatif reste hors du périmètre de ce format et de son lecteur de référence, qui se contentent de rendre la comparaison possible en exposant la valeur — mais aucune implémentation ne peut aujourd'hui la rendre sûre contre cet attaquant précis.

**Ce que cela corrige réellement : le cas non malveillant, et le malware qui ne cible pas ce mécanisme.** Une restauration accidentelle par l'utilisateur de la mauvaise sauvegarde rotative, ou un outil de synchronisation défaillant, reste invisible sans surveillance — mais devient détectable dès qu'un composant qui mémorise la dernière génération vue (l'agent résident, par exemple) la compare à l'ouverture. Un malware qui remplace le coffre sans savoir qu'il doit aussi falsifier cette mémoire externe est détecté de la même façon. **Un attaquant local qui vise spécifiquement ce mécanisme ne l'est pas** : il lui suffit de faire régresser la mémoire externe en même temps que le fichier, ce qu'aucune primitive de la plateforme ne l'empêche de faire à ce niveau de privilège. Ajouter ce champ après coup, une fois des coffres réels en circulation, aurait exigé de migrer chacun d'eux ; il est ajouté maintenant, avant toute publication, à la fois pour cela et pour le cas où la plateforme offrirait un jour une primitive utilisable — le champ serait déjà présent et authentifié.

Cela permet de détecter, dans les limites qui précèdent, la réapparition d'un mot de passe maître déjà changé, la résurrection d'une entrée supprimée, ou le retour d'un keyslot déjà révoqué — mais uniquement quand la cause est une restauration accidentelle ou un malware qui n'a pas anticipé ce mécanisme, jamais contre un attaquant qui l'anticipe.

### 12.2 `label_id` d'un keyslot n'est pas authentifié

L'AAD d'un keyslot (§6.2) couvre les octets `0..72` de son enregistrement — `kind`, les paramètres Argon2, le sel, le nonce. Le champ `label_id`, à l'offset `120..128`, est **hors de ce périmètre**. Quiconque peut écrire le fichier peut donc modifier le `label_id` d'un keyslot `Machine` sans invalider sa balise d'authentification.

Cela reste sans conséquence directe sur le déverrouillage : ouvrir un keyslot `Machine` exige toujours le secret machine correct, quel que soit le `label_id` affiché. Mais un lecteur ne doit jamais traiter `label_id` comme une valeur de confiance pour une décision de sécurité (par exemple, autoriser une opération parce que le `label_id` correspond à une machine attendue) : c'est un indice de correspondance à l'usage de l'interface, pas une garantie cryptographique.

---

## Annexe A — table de correspondance rapide

| Constante | Valeur |
|---|---|
| `MAGIC` | `SIDVAULT` (8 octets ASCII) |
| `FORMAT_VERSION` | `1` |
| `HEADER_PREFIX_LEN` | 88 octets |
| `AAD_CORE_LEN` | 42 octets |
| `generation` | offset 84, `u32` LE, sans borne — voir §6.3 et §12.1 |
| `KEYSLOT_RECORD_LEN` | 128 octets |
| `WRAPPED_LEN` | 48 octets (32 + balise 16) |
| `MAX_KEYSLOTS` | 32 |
| `MAX_INDEX_LEN` | 64 Mio (67 108 864 octets) |
| `MAX_ENTRY_COUNT` | 100 000 |
| `MAX_ENTRY_CIPHERTEXT_LEN` | 1 Mio (1 048 576 octets) |
| Nonce XChaCha20-Poly1305 | 24 octets |
| Balise Poly1305 (`TAG_LEN`) | 16 octets |
| Sortie Argon2id / HKDF-SHA256 | 32 octets |
| Bornes Argon2id `m_kib` | 8192 – 4 194 304 |
| Bornes Argon2id `t` | 1 – 16 |
| Bornes Argon2id `p` | 1 – 16 |
| `info` HKDF de récupération | `sidvault-recovery-v1` (ASCII, 21 octets) |
| Longueur clé de récupération imprimée | 56 caractères Base32, 8 groupes de 7 |

## Annexe B — corpus de compatibilité

`crates/sidvault-core/tests/fixtures/v1_minimal.svault` et `v1_complet.svault` sont des fichiers `.svault` réels versionnés dans le dépôt, exercés par la suite de tests du projet (`crates/sidvault-core/tests/format_corpus.rs`) pour garantir qu'une évolution future du code ne rend jamais illisible un fichier déjà produit par ce format de version 1. Ce sont des références de bout en bout complémentaires à ce document : un lecteur indépendant qui les ouvre correctement corrobore cette spécification.
