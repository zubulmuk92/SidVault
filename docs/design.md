# SidVault — Spécification de conception

**Date :** 2026-08-16
**Statut :** validé, prêt pour le plan d'implémentation
**Portée :** v1 complet

---

## 1. Contexte et objectifs

SidVault est un gestionnaire de mots de passe pour Windows 11, sans serveur, avec intégration navigateur. Usage personnel dans un premier temps, publication en open source (GitHub) ensuite, pour un usage personnel par des tiers.

L'objectif est un outil dont la sécurité repose entièrement sur des secrets détenus par l'utilisateur, jamais sur un tiers de confiance ni sur le secret du code.

### Contraintes structurantes

| Contrainte | Conséquence |
|---|---|
| Zéro serveur, zéro appel réseau | Pas de compte, pas d'auth distante, pas de sync native, pas de télémétrie |
| Windows 11 + navigateur uniquement | Pas de macOS, Linux ni mobile en v1 |
| Rust pour toute la logique | TypeScript uniquement pour l'extension, qui ne détient aucun secret |
| Open source à terme | Sécurité par conception publique (Kerckhoffs), format documenté, builds reproductibles |
| Coût zéro | Pas de certificat de signature de code payant |

### Critère de réussite

Le v1 est réussi quand l'utilisateur peut abandonner son gestionnaire actuel pour son usage quotidien : créer et retrouver ses identifiants, les voir remplis dans le navigateur en un geste, se voir proposer l'enregistrement des nouveaux comptes, et générer ses codes TOTP.

---

## 2. Modèle de menace

Les défenses sont dimensionnées contre des attaquants précis. Ce qui n'est pas listé ici n'est pas un objectif du projet.

### P1 — Vol ou perte de la machine (priorité haute)

Un attaquant obtient le fichier coffre, ou l'ordinateur entier, et l'attaque hors ligne sans limite de temps.

**Défenses :** Argon2id calibré, poivre de 256 bits (fichier-clé), chiffrement authentifié XChaCha20-Poly1305, keyslots liés au TPM pour les machines enrôlées.

### P1 — Phishing et sites malveillants (priorité haute)

Un site contrefait ou une iframe tierce tente de se faire livrer des identifiants par l'autofill.

**Défenses :** décision d'origine prise côté agent et non côté extension, comparaison sur le domaine enregistrable via la Public Suffix List, HTTPS obligatoire, refus systématique des iframes d'origine tierce, aucun remplissage sans geste utilisateur.

### P2 — Malware local (à traiter, non prioritaire en v1)

Un infostealer ou un keylogger s'exécute sous le compte de l'utilisateur.

**Défenses en v1 :** confinement des secrets dans un processus unique sans webview, déchiffrement des entrées à la demande, `VirtualLock`, verrouillage automatique agressif, `panic=abort` sans vidage mémoire, pipe restreint par ACL et par empreinte des binaires clients.

**Précision sur le déchiffrement à la demande :** cette défense limite un infostealer qui *scanne* la mémoire à la recherche de secrets en clair (mots de passe, notes) — elle ne protège pas contre un agent déverrouillé dont la mémoire est intégralement vidée, ce vidage contenant la clé de coffre qui déchiffre alors tout le fichier. L'état **Verrouillé-session** (§4.5, §7.2) atténue ce risque, mais partiellement et pendant une fenêtre limitée seulement : la clé de coffre y est scellée par le TPM tant que dure un verrouillage automatique (inactivité, veille, station verrouillée), et redevient résidente en mémoire — décryptant chaque entrée exactement comme en état Déverrouillé — dès qu'un unique geste Windows Hello en sort, et ce jusqu'au déclencheur de verrouillage suivant. **Ce n'est donc pas une frontière de sécurité supplémentaire** : un vidage mémoire survenant pendant que l'agent sert des révélations expose la clé tout aussi complètement qu'en état Déverrouillé. Sa valeur réelle est de raccourcir la durée pendant laquelle la clé se trouve en mémoire, pas de supprimer cette exposition. Décision de conception du jalon J2 — voir §4.5 et §7.2.

**Explicitement reporté :** durcissement anti-débogage. L'architecture est conçue pour l'accueillir sans réécriture.

**Livré depuis, hors de la séquence de jalons initiale** : la protection contre l'injection de DLL (`crates/sidvault-agent/src/win32/mitigation.rs` — points d'extension désactivés, chargement d'image restreint, signature Microsoft exigée, entre autres) et l'isolation par jeton restreint (`crates/sidvault-agent/src/win32/restricted_token.rs` — l'agent se relance lui-même sous un jeton dépourvu de tout privilège désactivable, `DISABLE_MAX_PRIVILEGE`, avant de faire quoi que ce soit d'autre). Vérifié en conditions réelles : le jeton restreint ne porte plus qu'un seul privilège (`SeChangeNotifyPrivilege`, que Windows n'autorise jamais à désactiver) contre cinq pour un processus ordinaire de la même session, et l'icône de barre système, la fenêtre de déverrouillage et le pipe nommé restent pleinement fonctionnels sous ce jeton. Les deux sont des réductions de surface, pas une nouvelle frontière contre la classe P2 : elles limitent ce que du code parvenant à s'exécuter *dans* le processus de l'agent pourrait faire au-delà de sa mémoire, elles ne l'empêchent pas d'y entrer.

### Hors périmètre

- **Coercition / accès forcé.** Pas de coffres cachés ni de déni plausible.
- **Attaquant disposant des droits administrateur** sur une machine où le coffre est déverrouillé.
- **Compromission matérielle** (implant, attaque par canal auxiliaire physique).

### Principe fondateur

> Tout mécanisme capable de récupérer le coffre sans le secret de l'utilisateur est, par définition, un mécanisme exploitable par un attaquant.

Il n'existe donc aucune porte de récupération. La résilience à la perte passe exclusivement par la **redondance du secret** (kit de récupération hors ligne), jamais par un contournement.

Corollaire appliqué : les questions secrètes sont **exclues du design**. Sans tiers de confiance pour arbitrer, elles ne peuvent être qu'un chemin de déchiffrement alternatif à faible entropie, qui deviendrait le maillon réellement attaqué.

---

## 3. Architecture retenue

**Approche D — agent résident minimal, interface à la demande.**

Le découpage suit la **durée de vie** des composants plutôt que leur fonction : ce qui réside en permanence est minimal et sans webview, ce qui est volumineux n'existe que pendant l'interaction.

| Composant | Nature | Durée de vie | Empreinte cible |
|---|---|---|---|
| `sidvault-agent` | Rust, Win32 minimal | résident | ~5-10 Mo |
| `sidvault-ui` | Tauri v2 (Rust + TS) | lancé à la demande | ~150 Mo, seulement ouvert |
| `sidvault-proxy` | Rust pur | éphémère, lancé par le navigateur | ~2 Mo |
| `sidvault` (CLI) | Rust pur | éphémère, lancé à la main | ~2 Mo |
| extension | TypeScript, Manifest V3 | vie du navigateur | négligeable |

Le client en ligne de commande a été ajouté à cette table après coup : il rend l'agent vérifiable de bout en bout avant qu'aucune interface graphique n'existe. L'omettre de l'architecture avait déjà produit un défaut au §7.1, où une énumération se prétendant exhaustive ne le couvrait pas.

### Chaîne de communication

```
Extension (TS) ──native messaging──► sidvault-proxy ──named pipe──► sidvault-agent
                                                                          │
sidvault-ui (Tauri) ──────────────────named pipe──────────────────────────┤
                                                                          ▼
                                                                  coffre .svault
```

Le native messaging est le seul canal autorisé entre une extension et un binaire local. Le proxy est lancé par le navigateur et meurt avec lui : il ne peut structurellement pas détenir le coffre. Cette topologie n'est pas un choix mais une contrainte des navigateurs.

### Propriétés obtenues

- La clé de coffre n'existe que dans `sidvault-agent`. Une faille dans WebView2 n'expose que ce qui est affiché à l'écran à cet instant.
- L'empreinte permanente est celle de l'agent seul, soit moins qu'un onglet vide.
- L'autofill fonctionne sans que l'interface soit ouverte, ce qui correspond au cas d'usage quotidien.
- L'architecture est déjà celle de la phase P2 : aucune migration à prévoir.

### Découpage en crates

```
sidvault-core     crypto, format de fichier, modèle de données.
                  Aucune I/O, aucun réseau, aucune notion de processus.
sidvault-proto    types de messages IPC (serde). Linké par tous.
sidvault-agent    processus résident. Linke core. Détient la clé de coffre.
sidvault-ui       app Tauri. Client du pipe. Ne linke JAMAIS core.
sidvault-proxy    relais native messaging. Client du pipe. Ne linke JAMAIS core.
sidvault          client en ligne de commande. Client du pipe. Ne linke JAMAIS core.
```

L'interdiction faite à `sidvault-ui`, `sidvault-proxy` et `sidvault` de dépendre de `sidvault-core` est une frontière appliquée par le compilateur, pas une convention.

**Une exception au « aucune I/O » de `sidvault-core`, bornée et vérifiable.** Le module `vault::backup` porte la rotation des sauvegardes, partagée par les deux écrivains du coffre plutôt que dupliquée chez chacun (§4.6). Sa partie décisionnelle est pure comme le reste du crate — elle ne voit que des noms de fichiers et un instant injecté. Sa partie qui lit un répertoire et supprime un fichier est derrière la fonctionnalité Cargo `fs`, **absente par défaut** : `cargo build -p sidvault-core` ne compile pas une ligne de `std::fs`, et seuls `sidvault-cli` et `sidvault-agent` demandent cette fonctionnalité. La propriété reste donc contrôlable en compilant, au lieu d'être affaiblie en une convention.

---

## 4. Noyau crypto et format de coffre

Section irréversible : une erreur ici se corrige par une migration de tous les coffres existants, pas par un correctif.

### 4.1 Hiérarchie de clés

```
mot de passe maître ─┐
                     ├─► Argon2id ──► clé maître ──┐
fichier-clé (poivre) ┘                             │
                                                   ├─► déchiffre la CLÉ DE COFFRE
clé de récupération ──► HKDF-SHA256 ───────────────┤
                                                   │
mot de passe maître + secret TPM ──► Argon2id ─────┘

                    CLÉ DE COFFRE (256 bits aléatoires, immuable)
                              │
                              ├─► chiffre l'index
                              └─► chiffre chaque entrée individuellement
```

La clé de coffre est tirée aléatoirement à la création et ne change jamais. Elle est stockée chiffrée en plusieurs exemplaires, un par **keyslot**, sur le modèle de LUKS.

### 4.2 Keyslots

| Slot | Facteurs | Usage |
|---|---|---|
| 0 | mot de passe maître + fichier-clé | Obligatoire sur toute machine non enrôlée |
| 1 | clé de récupération (kit papier) | Récupération |
| 2..n | mot de passe maître + secret TPM d'une machine | Usage quotidien sur machine enrôlée |
| `Hello` | secret aléatoire scellé par une clé Windows Hello de la machine, **sans mot de passe** | Option activée par l'utilisateur (§4.3, « Déverrouillage par Windows Hello seul ») |

**Nature du fichier-clé.** Le fichier-clé est généré par SidVault à la création du coffre : 256 bits issus du CSPRNG système, stockés dans un fichier de taille fixe. Il n'est jamais dérivé du contenu d'un fichier fourni par l'utilisateur — un document arbitraire aurait une entropie inconnue et souvent faible. Sa taille fixe et connue permet sa reproduction intégrale en QR code sur le kit de récupération.

**Propriété du keyslot 1, à énoncer explicitement.** La clé de récupération ouvre le coffre **à elle seule**, sans mot de passe maître ni fichier-clé — c'est sa raison d'être. Sa sécurité tient donc entièrement à ses 256 bits d'entropie et à son rangement physique hors ligne. Elle n'est jamais stockée sous forme numérique par l'application après sa génération.

Conséquences :

- Changer le mot de passe maître ne réchiffre que le keyslot 0, pas le coffre.
- La clé de récupération est un secret aléatoire de 256 bits : elle n'affaiblit aucun autre keyslot.
- Ajouter un facteur matériel (YubiKey) plus tard consiste à ajouter un keyslot, sans changer le format.

### 4.3 Enrôlement de machine

**Sur une machine inconnue**, aucun keyslot ne lui correspond. Le seul chemin d'entrée est le keyslot 0 : **mot de passe maître + fichier-clé**. Le fichier-clé est obligatoire pour tout premier accès sur une nouvelle machine ou un nouveau profil Windows.

**Mécanisme écarté, à consigner pour qu'il ne soit pas retenté.** Une première conception faisait reposer le keyslot de machine sur un secret *dérivé* d'une signature Windows Hello (`KeyCredentialManager::RequestSignAsync` : signer un défi fixe, condenser la signature obtenue). Cette approche a été abandonnée avant toute implémentation : `KeyCredentialManager` ne fait que **signer**, jamais chiffrer ni déchiffrer, et dériver un secret stable à partir d'une signature exige qu'elle soit *strictement identique d'un appel à l'autre* pour la même entrée — ce qui dépend entièrement de savoir si Windows Hello signe en PKCS#1 v1.5 (déterministe) ou en RSA-PSS (aléatoire par construction, salé). Ni la documentation publique ni une sonde technique dédiée n'ont permis de trancher cette question : la sonde compile et s'exécute correctement, mais l'invite biométrique/PIN qu'elle doit déclencher exige une session Windows interactive qu'aucun environnement d'exécution automatisé ne peut porter jusqu'à un humain capable d'y répondre. Fonder un keyslot sur une hypothèse de comportement interne non documentée et non vérifiable était jugé inacceptable pour ce composant, indépendamment de ce que la question aurait fini par trancher.

**Mécanisme retenu : un secret scellé, jamais un secret dérivé.** À l'enrôlement, l'application tire un secret de machine de 32 octets du CSPRNG système — exactement comme le fichier-clé (§4.2 ci-avant). Elle crée ensuite, via `NCryptCreatePersistedKey` sur le fournisseur `MS_PLATFORM_CRYPTO_PROVIDER` (CNG/NCrypt, Win32 direct, adossé au TPM), une clé RSA capable de **déchiffrer** — à la différence de `KeyCredentialManager`, qui n'expose que la signature côté WinRT. Cette clé est verrouillée derrière Windows Hello en posant `NCRYPT_UI_POLICY_PROPERTY` à sa création : toute opération sur la clé privée déclenche l'invite biométrique/PIN, exactement comme pour `KeyCredentialManager`. Le secret de machine est chiffré par cette clé ; le texte chiffré obtenu est stocké dans un fichier à côté du coffre, propre à cette machine (détails de gestion en §7.2). Au déverrouillage, l'application déchiffre ce fichier avec la même clé — ce qui redemande Windows Hello — pour récupérer le secret de machine, qui alimente ensuite le keyslot 2..n exactement comme avant : ni le format du keyslot, ni sa dérivation (`crates/sidvault-core/src/keyslot.rs`) ne changent, seule la provenance du secret change.

Ce mécanisme est déterministe **par construction**, non par hypothèse sur un comportement non documenté : les octets récupérés au déverrouillage sont ceux qui ont été stockés au moment du chiffrement, pas des octets redérivés d'une opération cryptographique dont le résultat pourrait varier d'un appel à l'autre. Déchiffrer un texte chiffré fixe avec une clé fixe produit toujours le même résultat, par définition — contrairement à signer, où faire varier le résultat d'un appel à l'autre est un choix de conception légitime de l'implémentation sous-jacente, pas un défaut.

**Au quotidien sur machine enrôlée** : mot de passe maître + Windows Hello. Le fichier-clé n'est plus requis.

Le mot de passe maître reste exigé même sur machine enrôlée : sans lui, le vol de l'ordinateur suffirait à ouvrir le coffre, ce qui violerait P1.

**Windows Hello indisponible** : repli automatique et signalé sur fichier-clé obligatoire à chaque déverrouillage. Jamais de dégradation silencieuse.

Le déclencheur réaliste de ce repli est l'**absence de geste Windows Hello enrôlé** — aucun code PIN ni biométrie provisionnés, geste supprimé, ou politique d'entreprise qui l'interdit. C'est le cas qui se présentera en pratique : Windows 11 impose TPM 2.0, mais ne rend pas Windows Hello obligatoire. Nommer l'absence de TPM comme condition principale serait trompeur pour quiconque implémente ce paragraphe au pied de la lettre et ne testerait que « puce absente » en croyant avoir couvert le cas. L'absence de TPM reste un déclencheur secondaire, avec la même conséquence. La même règle s'applique enfin si le fichier scellé décrit ci-dessus, ou la clé NCrypt qui le déchiffre, est absent ou illisible sur une machine par ailleurs déjà enrôlée (§7.2) : la machine redevient non enrôlée du point de vue du keyslot, jamais un coffre inutilisable.

**Correction (2026-11-27), à lire avant le paragraphe « Mécanisme retenu ».** Une clé `MS_PLATFORM_CRYPTO_PROVIDER` protégée par `NCRYPT_UI_POLICY_PROPERTY` ne déclenche pas Windows Hello : elle demande un mot de passe propre à la clé. Le fournisseur qui range une clé derrière le geste Hello est `MS_NGC_KEY_STORAGE_PROVIDER` (« Microsoft Passport Key Storage Provider ») : clé RSA dans le conteneur Windows Hello de l'utilisateur, adossée au TPM, dont chaque déchiffrement affiche l'invite Hello (empreinte, visage ou PIN Windows). C'est lui qu'utilise `crates/sidvault-agent/src/win32/hello.rs`, et c'est lui que devra utiliser le keyslot `Machine` le jour où il sera implémenté.

**Déverrouillage par Windows Hello seul (option, 2026-11-27).** À la demande de l'utilisateur, et en connaissance des conséquences ci-dessous, l'application peut activer un keyslot `Hello` qui ouvre le coffre **sans mot de passe maître** : un secret aléatoire de 32 octets, dérivé par HKDF, dont la seule copie est scellée avec sa date d'expiration par une clé Passport dans `hello.bin`, à côté du coffre. Spec : `docs/conception/specs/2026-11-27-deverrouillage-windows-hello-design.md`. Ce que cela change à la phrase « le mot de passe maître reste exigé même sur machine enrôlée » :

- Option désactivée (par défaut) : la phrase reste vraie.
- Option activée : un voleur de la machine ouvre le coffre s'il produit un geste Hello, c'est-à-dire l'empreinte **ou le PIN Windows**. Le PIN est protégé par l'anti-martèlement du TPM, pas contre un regard par-dessus l'épaule.
- Le mot de passe redevient obligatoire 7 jours après le dernier déverrouillage par mot de passe ; l'échéance est scellée avec le secret, donc impossible à prolonger sans avoir déjà ouvert le coffre. Chaque déverrouillage par mot de passe tire un nouveau secret.
- Le mot de passe + fichier-clé et la clé de récupération continuent d'ouvrir le coffre en toutes circonstances ; un slot `Hello` ne compte jamais comme porte de secours (`remove_keyslot`).
- Réinitialiser Windows Hello détruit la clé : Hello cesse de fonctionner, rien n'est perdu. Copier le coffre ailleurs n'emporte pas la clé.

Ce choix ne change rien à la protection contre le brute-force du geste Hello : l'anti-hammering matériel du TPM protège l'accès à la clé NCrypt exactement comme il aurait protégé l'accès à une clé `KeyCredentialManager` — c'est la même puce et la même politique de verrouillage progressif après échecs ; seule l'API Windows utilisée pour l'atteindre change.

### 4.4 Primitives

| Rôle | Primitive | Justification |
|---|---|---|
| Dérivation | **Argon2id** | Résistance GPU/ASIC par coût mémoire |
| Poivre | fichier-clé en paramètre `secret` d'Argon2 | Usage prévu par la spécification Argon2 |
| Clé de récupération | **HKDF-SHA256** | Le secret est déjà à 256 bits d'entropie ; un KDF coûteux n'apporterait rien |
| Chiffrement | **XChaCha20-Poly1305** | AEAD ; nonce de 192 bits rendant les nonces aléatoires sûrs ; temps constant sans dépendance à l'AES matériel |
| Comparaisons | `subtle` | Temps constant |
| Aléa | `getrandom` (→ `BCryptGenRandom`) | CSPRNG du système |

**Calibrage Argon2id :** cible de ~1,5 s, mémoire maximisée en priorité (512 Mio à 1 Gio selon la RAM disponible), passes ajustées ensuite pour atteindre la cible. Mesuré à l'installation, inscrit dans l'en-tête du fichier. La mémoire est le paramètre qui pénalise réellement une attaque parallélisée.

**Règle absolue : aucune primitive cryptographique écrite à la main.** Uniquement des crates RustCrypto largement déployées.

### 4.5 Format de fichier `.svault`

Fichier unique, binaire, versionné par un magic et un numéro de format.

**En-tête — en clair, mais authentifié.**
Magic, version de format, paramètres Argon2, sels, table des keyslots. En clair par nécessité (il faut le lire pour dériver la clé). Il sert de données associées (AAD) à toutes les opérations AEAD du fichier : toute modification de l'en-tête — par exemple pour affaiblir les paramètres Argon2 — rend le coffre illisible plutôt que vulnérable.

**Index — chiffré en un bloc.**
Identifiants, titres, URLs, tags, horodatages. Déchiffré intégralement au déverrouillage, ce qu'impose la recherche instantanée.

**Corps des entrées — chiffrés individuellement.**
Chaque mot de passe, note et secret TOTP possède son propre chiffrement et son propre nonce. Déchiffré **uniquement à la demande**, effacé immédiatement après usage.

Cette granularité ne protège pas un agent déverrouillé dont la mémoire est intégralement vidée : ce vidage contient la clé de coffre, qui déchiffre alors l'intégralité du fichier — corps chiffrés compris, déjà en possession de l'attaquant à ce stade. Sa propriété réelle est plus étroite mais réelle : elle limite un infostealer qui *scanne* la mémoire à la recherche de chaînes en clair plutôt que de localiser une clé de 32 octets, et c'est le socle sur lequel repose l'état **Verrouillé-session** de la §7.2 : la clé de coffre y est scellée par le TPM pendant les périodes de verrouillage automatique (inactivité, veille, station verrouillée), et redevient résidente en mémoire — décryptant chaque entrée à la demande, exactement comme en état Déverrouillé — dès qu'un geste Windows Hello unique fait sortir l'agent de cet état, et le reste jusqu'au déclencheur de verrouillage suivant.

**Énoncé honnêtement plutôt que survendu : Verrouillé-session n'est pas une seconde frontière de sécurité pendant que l'agent sert des révélations.** Une fois le geste Hello effectué, un vidage mémoire complet expose la clé de coffre aussi entièrement qu'en état Déverrouillé — il n'y a pas de scellement par révélation individuelle. Ce que cet état apporte réellement, c'est de raccourcir la fenêtre pendant laquelle la clé réside en mémoire : tant que l'agent n'a subi aucune activité justifiant sa présence en clair, la clé reste scellée plutôt que résidente indéfiniment. C'est une décision de conception du jalon J2, dont le coût — un geste Windows Hello à chaque sortie de l'état, jamais à chaque révélation — est énoncé ici plutôt qu'en plein J2, précisément parce que la formulation antérieure de ce paragraphe le sous-estimait.

### 4.6 Intégrité et durabilité

**Écritures atomiques :** fichier temporaire → `fsync` → renommage atomique. Une coupure en cours de sauvegarde ne peut pas détruire un coffre.

**Sauvegardes automatiques :** à chaque écriture, rotation de copies horodatées du fichier chiffré. Les copies sont aussi inexploitables que l'original sans le secret. Protection contre corruption, ransomware et suppression accidentelle.

**Ce que la rotation borne réellement aujourd'hui, et pourquoi c'est de la sécurité.** La rotation est bornée par **deux** limites qui s'appliquent ensemble, la première qui mord décidant : les **dix** sauvegardes les plus récentes, et rien de plus vieux que **quatre-vingt-dix jours**. Le compte seul ne suffisait pas : un coffre écrit une fois par trimestre garderait dix copies couvrant deux ans et demi. Car une sauvegarde reste ouvrable avec les facteurs qui étaient valides à l'instant où elle a été écrite — donc quiconque change son mot de passe maître **parce qu'il a fui** laisse, derrière ce mot de passe, autant de copies complètes et lisibles de son coffre qu'il existe de sauvegardes antérieures. Borner la rotation referme cette fenêtre au bout d'un nombre d'écritures et d'une durée connus ; ce n'est pas du ménage, et la croissance du disque en est la moitié la moins grave.

La purge est **conservatrice par construction** : jamais la sauvegarde la plus récente, jamais rien si le coffre courant est absent ou ne se relit pas — c'est exactement le moment où les sauvegardes sont tout ce qui reste —, jamais un nom qui ne correspond pas au motif exact du `docs/j2a-spec.md` §2.3, analysé plutôt que déduit de l'ordre du répertoire ou des horodatages du système de fichiers, et jamais une écriture de coffre mise en échec parce que le ménage a échoué. Elle passe après que le fichier neuf est en place, jamais avant.

**Implémentation unique**, dans `sidvault_core::vault::backup` : le CLI et l'agent l'appellent tous les deux au lieu d'en porter chacun une copie, comme c'était le cas. La décision — quel fichier peut être détruit — y est du calcul pur avec l'instant courant injecté ; la seule partie qui touche au système de fichiers est derrière la fonctionnalité `fs` du crate, absente par défaut, de sorte que « le noyau ne fait aucune I/O » (§3) reste vérifiable en compilant.

**Ce qui n'est pas encore branché** : `backup_count` (`docs/j2a-spec.md` §2.6) n'est pas lu, aucun `config.toml` n'étant encore chargé. Les deux bornes sont donc les constantes ci-dessus, et le réglage par configuration reste à faire.

**Ce que la rotation ne fait délibérément pas :** les commandes de rotation de facteur ne suppriment pas les sauvegardes antérieures et ne proposent pas de le faire. Elles **disent** que ces copies s'ouvrent encore avec l'ancien facteur et où elles sont. Détruire l'état précédent à l'instant même où le coffre vient d'être réécrit serait le plus mauvais moment imaginable — c'est là que ces copies peuvent être la seule version intacte — et une invite à ce moment-là serait pire encore qu'une suppression silencieuse. Le fait est énoncé, la décision laissée au propriétaire, et la borne ci-dessus s'en charge d'elle-même au fil des écritures suivantes.

**Compteur de génération et ses limites, à énoncer honnêtement.** L'en-tête porte un compteur `generation` (`u32`), incrémenté à chaque sauvegarde et lié cryptographiquement à l'index (`docs/format-svault.md` §6.3). Sans lui, un outil de synchronisation défaillant, l'utilisateur restaurant par erreur la mauvaise des sauvegardes rotatives du §4.6 précédent (dix par défaut), ou un malware local qui ignore ce mécanisme peut faire réapparaître silencieusement un mot de passe déjà changé, ressusciter une entrée supprimée ou faire revivre un keyslot révoqué — toute version historique valide du fichier s'authentifiant, sans lui, aussi bien que la version courante.

**Recherche menée sur Windows 11, à conserver ici pour qu'elle ne soit pas refaite.** La détection réelle exigerait de comparer ce compteur à un état monotone conservé en dehors du fichier, résistant à la falsification. Trois chemins plausibles ont été examinés pour l'obtenir à partir d'un processus tournant avec les seuls droits utilisateur, et aucun ne convient :

- Les commandes brutes de compteur monotone du NV TPM ne constituent pas un chemin documenté ni pris en charge côté application, et l'espace NV est rare et très majoritairement réservé au système.
- `NCryptCreatePersistedKey` sur le fournisseur Platform Crypto Provider n'expose aucune primitive de compteur.
- L'anti-hammering de Windows Hello est un verrou d'authentification interne à la puce, pas un compteur applicatif exposé.

**Aucun compteur monotone résistant à la falsification n'est donc disponible à un processus utilisateur sur Windows 11.** Ce n'est pas un manque que le jalon J2 comblerait en y consacrant plus de travail : ce n'est pas soluble à ce niveau de privilège avec ce que la plateforme offre aujourd'hui. Tout état que `sidvault-agent` conserverait à côté du coffre — fichier, valeur de registre, secret protégé par DPAPI — est écrit avec exactement les mêmes droits que le coffre lui-même : l'attaquant capable de restaurer une ancienne version du fichier restaure tout aussi facilement l'état externe censé le contredire, puisque c'est précisément l'attaquant que ce compteur vise à arrêter.

**Ce que le compteur apporte réellement.** Il détecte une restauration accidentelle par l'utilisateur de la mauvaise sauvegarde rotative — un événement réel et probable, que le §4.6 précédent rend possible en conservant plusieurs copies (dix par défaut). Il détecte aussi un malware local peu sophistiqué qui remplace le fichier du coffre sans savoir qu'il doit également faire régresser la génération mémorisée par l'agent. **Il ne détecte pas un attaquant local déterminé qui fait régresser les deux à la fois** : face à l'attaquant P2 tel que défini au §2, ce compteur n'est pas une défense. Il est ajouté au format maintenant, avant toute publication, pour deux raisons : le format se fige à cette étape et l'ajouter après coup exigerait de migrer chaque coffre existant ; et si la plateforme finit par exposer une primitive utilisable, le champ est déjà présent et authentifié, prêt à la recevoir.

### 4.7 Traitement des secrets en mémoire

Tous les secrets sont portés par des types `Zeroizing` / `Secret`, dont l'implémentation `Debug` affiche `[REDACTED]`. `VirtualLock` est appliqué aux pages contenant la clé maîtresse et la clé de coffre pour les tenir hors du fichier d'échange.

**Limite assumée et documentée :** Rust ne garantit pas l'absence de copies résiduelles (déplacements, réallocations). Ces mesures réduisent la fenêtre d'exposition sans l'annuler. C'est précisément pourquoi le confinement dans l'agent et le déchiffrement à la demande comptent davantage que la zeroization elle-même.

### 4.8 Kit de récupération

Généré à la création du coffre et présenté à l'impression : clé de récupération de 256 bits en Base32 groupée (transcriptible à la main) et copie du fichier-clé en QR code. Destiné à un rangement physique hors ligne.

C'est le seul mécanisme de survie à la perte du fichier-clé ou du mot de passe maître. L'application insiste sur sa génération lors de la création du coffre et refuse de considérer l'initialisation terminée avant confirmation explicite de l'utilisateur.

**Le kit n'est pas figé à la création, contrairement à ce que ce paragraphe laissait entendre.** La clé de récupération n'est pas réaffichable — le coffre n'en garde que le keyslot qu'elle ouvre (§4.2) — mais un kit perdu se **remplace** : on tire une nouvelle clé de 256 bits et on réemballe le keyslot 1 autour d'elle, ce qui ne réécrit que ses 128 octets et ne touche ni l'index ni les corps d'entrées. Le nouveau kit est présenté et confirmé exactement comme à la création, et **avant** toute écriture : l'ancienne clé cesse d'ouvrir le coffre à l'instant où le fichier réécrit prend la place de l'actuel, jamais avant. La surface est celle de la création, et pour la même raison de classification (§5.2 point 3, §7.1).

Deux gardes accompagnent cette opération, comme le changement de mot de passe maître : elle exige le mot de passe maître courant et le fichier-clé — sans quoi la clé de coffre à réemballer n'est même pas obtenue —, et le fichier candidat est **rouvert avec le nouveau facteur avant de remplacer l'ancien**. Un keyslot réécrit de travers ne se découvrirait sinon qu'au déverrouillage suivant, quand l'ancien facteur ne fonctionne déjà plus : la perte serait totale.

---

## 5. Protocole IPC

### 5.1 Règle unique

> L'agent ne renvoie jamais un secret que le client n'a pas explicitement réclamé, entrée par entrée.

Il n'existe aucun message « donne-moi le coffre ». `ListEntries` retourne des métadonnées — jamais un mot de passe. Obtenir un secret exige un `RevealSecret { id, origine, raison }` nominatif et journalisé, soumis aux règles d'origine de la section 6 lorsqu'il provient du navigateur.

Conséquence : compromettre entièrement l'interface ou le proxy ne livre pas le coffre, mais seulement la capacité de demander des entrées une par une — de façon bruyante, journalisée et interruptible par le verrouillage.

### 5.2 Sécurisation du canal

Named pipe `\\.\pipe\sidvault-<SID utilisateur>`, avec trois verrous :

1. **ACL restreinte au SID de l'utilisateur courant.** Aucun autre compte de la machine ne peut ouvrir le pipe.
2. **Vérification du binaire client.** À la connexion, l'agent récupère le PID du client, ouvre immédiatement un handle sur ce processus et conserve ce handle pour toutes les vérifications ultérieures — un PID est recyclable, un handle ne l'est pas. Il résout le chemin de l'exécutable, **le canonise** (`GetFinalPathNameByHandleW`) avant toute comparaison, vérifie qu'il se trouve sous `%ProgramFiles%\SidVault\` et que son empreinte SHA-256 correspond au manifeste écrit à l'installation. `%ProgramFiles%` n'étant accessible en écriture qu'aux administrateurs, un malware s'exécutant sous le compte utilisateur ne peut ni y déposer un faux client, ni altérer le manifeste. La canonisation n'est pas une précaution décorative : une comparaison par simple préfixe de chaîne est défaite par une jonction NTFS pointant, sous une apparence `%ProgramFiles%\SidVault\...`, vers un emplacement inscriptible par l'utilisateur.

   Ce manifeste porte aussi, pour chaque empreinte, la **classe de confiance** du binaire au sens du point 3 : c'est lui, et rien d'autre, qui rend cette classe non falsifiable. Sa protection vaut donc exactement ce que valent les droits sur le répertoire qui le contient — d'où l'exigence d'un répertoire inscriptible par les seuls administrateurs. **Tant que l'installeur n'existe pas** (il est livré par J5), les jalons antérieurs fonctionnent contre un manifeste de développement reconstruit au démarrage, dont la garantie est nulle contre un attaquant capable d'écrire à côté de l'agent : le mécanisme, ses limites et la date à laquelle elles cessent d'être acceptables sont spécifiés en `docs/j2a-spec.md` §4.2.1.
3. **Trois classes de confiance, déterminées par capacité.** La vérification ci-dessus établit de façon non falsifiable la classe de chaque connexion. Le principe qui les sépare est énoncé ci-dessous une fois pour toutes ; il vaut pour tout composant futur, sans exception ni analogie.

   > **La classe de confiance d'un client est déterminée par le fait qu'il linke ou non un moteur de rendu web, et par l'endroit d'où proviennent ses requêtes — jamais par le fait qu'il s'exécute ou non sur la même machine.**

   | Classe | Définition | Membre actuel | Ce qu'elle peut faire de plus |
   |---|---|---|---|
   | **`Terminal`** | Ne linke aucun moteur de rendu web, et ne s'exécute que sur invocation délibérée de l'utilisateur | `sidvault` (CLI) | Lire le mot de passe maître et le transmettre ; recevoir le fichier-clé et la clé de récupération à la création du coffre |
   | **`Renderer`** | Linke un moteur de rendu web | `sidvault-ui` (Tauri / WebView2) | Rien de plus qu'un client ordinaire du coffre déverrouillé |
   | **`Browser`** | Provient d'une page web, par le proxy | `sidvault-proxy` | Rien — classe la plus restreinte |

   **Ce que la classe `Renderer` ne peut jamais faire, dans les deux sens :** envoyer ou recevoir le mot de passe maître, les octets du fichier-clé, ou la clé de récupération. Pour obtenir un coffre déverrouillé, elle demande à l'agent de faire apparaître **sa propre fenêtre native** — une requête qui ne porte aucun secret, dans aucun sens (§7.1). La classe `Browser` hérite de cette interdiction et y ajoute les siennes : refus structurel de la graine TOTP et de tout domaine enregistrable pré-calculé (§6.2, §6.6), refus de l'export sous toute forme, et refus prononcé avant même le décodage des champs propres au message.

   **Pourquoi cette formulation, et non celle qui l'a précédée.** La rédaction initiale — « ces opérations n'existent que dans l'interface » — datait d'une architecture à quatre composants où le déverrouillage n'existait que dans une fenêtre native ; elle interdisait à la lettre tout déverrouillage par le pipe et rendait l'agent invérifiable de bout en bout avant l'existence de sa surface graphique. Sa correction a rangé le client en ligne de commande et l'interface graphique dans un même « palier local », défini par le **lieu d'exécution**. C'était le mauvais axe, et il rouvrait précisément le trou que toute l'architecture existe pour fermer : `sidvault-ui` est une application Tauri, donc WebView2, et la ranger avec le CLI autorisait la clé de récupération — qui ouvre le coffre **à elle seule** (§4.2) — à entrer dans un moteur de rendu web. Le critère liant n'est ni le canal, ni la machine : c'est la capacité.

La vérification par empreinte remplace la signature Authenticode : elle offre la même garantie contre le même attaquant, sans certificat, sans coût et sans expiration — condition nécessaire à une distribution open source où chaque utilisateur compile ou installe son propre binaire.

#### Ce que la vérification par empreinte ne donne pas, et il faut le lire avant de s'y fier

Deux limites, découvertes en auditant le code livré plutôt qu'en relisant ce document. Aucune des deux n'est corrigeable par un ajustement du mécanisme : ce sont des propriétés de sa forme.

**1. La racine de confiance réellement utilisée était inscriptible par l'utilisateur — tranché depuis.** Ce point fondait toute sa garantie sur `%ProgramFiles%\SidVault\`, inaccessible en écriture hors administrateur, alors que `scripts/install.ps1` installait dans `%LOCALAPPDATA%\Programs\SidVault`. **L'arbitrage est désormais tranché en faveur de `%ProgramFiles%`**, après qu'un test d'intrusion a démontré le vecteur voisin du député embrouillé (§5.2 ci-dessous) avec un mot de passe réellement exfiltré : `scripts/install.ps1` installe maintenant sous `%ProgramFiles%\SidVault` par défaut et exige des droits administrateur (`#Requires -RunAsAdministrator`), avec une migration explicite pour toute installation antérieure. Le coût assumé : l'obstacle réel qu'exiger des droits administrateur représente pour l'installation d'un gestionnaire de mots de passe personnel — jugé, après ce test, inférieur au coût d'une racine de confiance qu'un programme quelconque du même compte pouvait réécrire.

**2. Le député embrouillé : exécuter le vrai binaire plutôt qu'en déposer un faux.** Même avec une racine correctement protégée, la vérification par empreinte ne dit **qui** parle qu'en identifiant *quel exécutable* parle. Or `sidvault-proxy.exe` est lançable par n'importe quel processus du même utilisateur, et il dialogue sur son entrée standard. Un tel processus n'a donc rien à écrire nulle part : il lance le relais légitime et obtient à travers lui la classe `Browser`.

Le relais s'en défend autant qu'un relais peut le faire, et cette défense est réelle : sa liste d'origines autorisées est lue dans le manifeste d'hôte voisin du binaire, jamais dans un argument ni dans une variable d'environnement, tous deux sous le contrôle de qui lance le processus (`crates/sidvault-proxy/src/origine.rs`). Mais l'**origine appelante**, elle, ne peut venir que de la ligne de commande — c'est ainsi que les navigateurs la transmettent — et l'identifiant d'une extension n'est pas un secret : il se lit dans ce même manifeste d'hôte, situé dans le profil de l'utilisateur.

Ce que cela donne à un attaquant local, énoncé sans adoucissement : `ListEntries`, donc l'inventaire complet des métadonnées du coffre, puis `FillCredential` sur l'origine propre de chaque entrée, donc le mot de passe de **toute entrée portant une URL**.

**Ce paragraphe décrivait une vérification du processus parent comme trop fragile pour être livrée. Elle l'a été, après qu'un test d'intrusion a exécuté ce vecteur avec un mot de passe réel exfiltré d'un coffre de test.** `crates/sidvault-proxy/src/parent.rs` exige désormais que le parent **effectif** du relais soit `chrome.exe`, `msedge.exe` ou `opera.exe`, obtenu par un instantané Toolhelp — Windows n'expose aucun appel direct « qui m'a lancé ». « Effectif » et non « direct » : Chromium interpose sur Windows un `cmd.exe` entre le navigateur et l'hôte natif, pour rediriger l'entrée et la sortie standard vers les tubes du native messaging, si bien qu'un contrôle arrêté au parent direct refusait **tout** navigateur sans exception. Le module remonte donc d'un rang, mais seulement quand le parent direct est exactement le `cmd.exe` de `System32` — chemin complet comparé, parce que ce nom-là n'est pas un constat parmi d'autres : c'est le jeton qui autorise à ignorer le parent réel et à en juger un autre — et seulement si le grand-parent est né avant lui (`GetProcessTimes`), ce qu'un recyclage de PID ne peut pas falsifier. La fragilité pressentie reste réelle et honnêtement consignée dans ce module : un navigateur déjà compromis (extension malveillante, injection) garde un parent légitime que cette vérification ne voit pas ; un lanceur intermédiaire légitime peut la casser pour un usage honnête ; et surtout, un processus du même compte peut se **déclarer** engendré par le navigateur via `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`, sans course ni recyclage — limite de fond de toute vérification de parenté sur cette plateforme. Ce n'est donc pas la barrière parfaite que ce paragraphe jugeait inatteignable — elle ne l'est toujours pas — mais elle ferme le geste le plus simple du vecteur démontré : lancer le relais directement depuis un shell ou un script, sans jamais toucher à un navigateur.

**Ces deux limites tombent dans ce que le modèle de menace exclut déjà** : du code s'exécutant sous le compte de l'utilisateur, pendant que le coffre est déverrouillé, est hors périmètre en v1 (§2), et un tel code peut de toute façon lire la mémoire des processus. Elles sont consignées ici parce que le paragraphe qui précède se lit, sinon, comme si la vérification par empreinte constituait une barrière contre lui. Elle n'en est pas une. Elle empêche un client **négligent** ou **périmé** de se faire servir ; elle n'empêche pas un client **hostile** ayant les droits de l'utilisateur.

### 5.3 Transport

Messages `serde` sérialisés en **CBOR**, préfixés de leur longueur. CBOR plutôt que JSON parce que les secrets binaires n'ont pas à transiter en Base64 et qu'un parseur binaire strict offre une surface d'attaque moindre qu'un parseur JSON tolérant.

Chaque requête porte un identifiant de corrélation. L'agent sert ses clients de façon concurrente : le proxy ne doit jamais attendre la fin d'une interaction dans l'interface.

---

## 6. Autofill et anti-phishing

### 6.1 Principe

L'extension ne détient aucun secret et n'effectue aucune opération cryptographique. Elle observe la page et détermine *quel champ* remplir. C'est **l'agent** qui décide *s'il a le droit* de répondre. La décision de sécurité vit dans le processus Rust, qui ne partage rien avec le navigateur.

### 6.2 Règles d'origine

Appliquées côté agent, sans exception :

1. **Égalité exacte de l'hôte.** `login.example.co.uk` ne correspond **pas** à `example.co.uk` : il faut avoir enregistré l'URL exacte. Jamais de comparaison par sous-chaîne, jamais de joker, jamais de suffixe — `evil-github.com`, `github.com.evil.net` et `login.github.com` sont tous refusés contre une entrée `github.com`.

   **Cette règle a été durcie en cours de route**, et l'ancienne version disait le contraire : comparaison sur le domaine enregistrable (eTLD+1) via la Public Suffix List, `login.example.co.uk` correspondant à `example.co.uk`. Trois raisons de l'avoir abandonnée. D'abord, une comparaison eTLD+1 exige une Public Suffix List **embarquée**, donc figée au jour de la compilation dans un produit qui s'interdit tout appel réseau — et une liste périmée se trompe du côté permissif, silencieusement. Ensuite, accepter n'importe quel sous-domaine accorde le mot de passe à quiconque obtient un sous-domaine chez le même hébergeur, ce qui est un scénario ordinaire et non théorique. Enfin, le coût du choix strict est visible et réparable par l'utilisateur — il ajoute l'URL exacte à son entrée — là où le coût du choix permissif serait invisible jusqu'au jour où il se réalise.
2. **HTTPS obligatoire.** Aucun remplissage sur HTTP, sauf exception ajoutée explicitement par l'utilisateur, entrée par entrée.
3. **L'origine provient du navigateur, jamais de la page.** L'URL de décision est celle rapportée par l'API navigateur pour l'onglet, jamais une valeur transmise par le script de contenu.
4. **Aucun remplissage dans une iframe d'origine tierce.** Si le formulaire de connexion se trouve dans une iframe cross-origin, SidVault refuse et affiche à l'utilisateur quelle origine réclame réellement ses identifiants.

   Le message `FillCredential` porte donc **deux** origines : celle du cadre contenant le formulaire, et celle du document de premier niveau — celle que l'utilisateur lit dans sa barre d'adresse. L'agent refuse dès qu'elles diffèrent, et ce contrôle précède la comparaison aux URLs enregistrées : une iframe `github.com` incrustée dans une page `evil.net` est refusée bien que son origine corresponde parfaitement à l'entrée. C'est exactement le cas visé — l'utilisateur croit confier ses identifiants au site qu'il voit.

   Une origine de premier niveau **absente** est refusée, jamais supposée égale à celle du cadre : la supposer offrirait à tout client un contournement de cette règle consistant simplement à omettre le champ.
5. **Correspondance exacte ou silence.** Aucune suggestion approximative.

6. **Le code TOTP est soumis aux mêmes règles que le mot de passe, pour la classe `Browser`.** Ajouté après avoir constaté que ce n'était pas le cas.

Les homographes IDN (`xn--pypal-4ve.com` affiché comme `paypal.com`) sont traités gratuitement par ces règles, la comparaison opérant sur la forme punycode.

#### Le point 6 corrige une asymétrie du modèle, et il est désormais implémenté

**L'asymétrie qu'il corrigeait, énoncée telle qu'elle était.** `FillCredential` verrouillait un mot de passe derrière une égalité d'origine exacte et le refus des cadres tiers, tandis que `TotpCode` était ouvert à toutes les classes et ne portait qu'un identifiant d'entrée — aucune origine, donc aucune vérification. Or `ListEntries` est lui aussi ouvert à `Browser`, et c'est de là que viennent les identifiants. Un client de cette classe pouvait donc énumérer le coffre, puis demander le code TOTP **vivant de n'importe quelle entrée**, en continu.

Le raisonnement qui avait ouvert `TotpCode` à toutes les classes était que le remplissage automatique en a besoin, et que le code n'est pas la graine ; il était exact et insuffisant. La graine est bien protégée — `RevealTotpConfig` est refusé à `Browser` — mais **c'est le code, et non la graine, qui sert à se connecter**. Protéger la graine tout en distribuant les codes revenait à verrouiller la porte en laissant les clés sur le palier : une extension compromise, ou un programme local exploitant le chemin du député embrouillé (§5.2), obtenait l'inventaire du coffre et le second facteur de chaque entrée. Associé à un mot de passe obtenu ailleurs — hameçonnage, fuite d'un site — c'était une prise de contrôle de compte complète, authentification à deux facteurs comprise. La double authentification n'est plus un obstacle si l'un des deux facteurs se demande sans condition.

**Ce qui est livré.** `TotpArgs` porte les deux mêmes origines que `FillArgs` — celle du cadre et celle du document de premier niveau — et `sidvault_agent::actor::handle_totp` applique à un client `Browser` **exactement** le verdict que `handle_fill_credential` applique au mot de passe : le même appel à `sidvault_agent::origin::verdict`, les mêmes sept règles, le même `ClientNotAllowed` indistinguable pour tous les refus, le même journal local pour les distinguer. Il n'existe pas de second comparateur, plus permissif, réservé au code ; un test épingle l'égalité des deux verdicts sur les mêmes entrées, de sorte qu'une divergence future entre les deux chemins échoue quel que soit son sens.

Deux points méritent d'être dits, parce qu'ils ne se déduisent pas du reste :

- **Le message reste ouvert aux trois classes**, et le resserrer aurait été une erreur de diagnostic : cela n'aurait pas mieux protégé le code, cela aurait supprimé le remplissage du second facteur. Ce qui a changé n'est pas qui peut demander, c'est ce qu'il faut déclarer pour être servi.
- **Les deux champs d'origine sont facultatifs sur le fil et obligatoires à l'usage.** Ils sont `#[serde(default)]` pour qu'un client compilé avant eux continue de se décoder, et une absence donne la chaîne **vide** — jamais comblée par l'autre origine, jamais interprétée comme « pas de page, donc pas de contrôle ». Un client `Browser` qui ne déclare rien est **refusé**, ce qui est la seule lecture possible : si l'omission valait dispense, omettre le champ serait le contournement que ce champ existe pour fermer. C'est la leçon déjà tirée sur `top_origin` au point 4, appliquée deux fois.

**Les classes `Terminal` et `Renderer` appellent ce message sans origine**, comme elles appellent `RevealSecret` — ce sont elles qui affichent le coffre à son propriétaire, et `sidvault totp` comme la fenêtre de bureau continuent donc de fonctionner sans rien déclarer. Une origine venue d'elles est **refusée**, non ignorée : `docs/j2a-spec.md` §5.2 la tient pour *interdite* et non pour facultative, et ces classes n'ont aucune page dont elles pourraient honnêtement en déclarer une. Sur le chemin du remplissage, cette interdiction est appliquée en fermant tout le message à ces deux classes ; ici le message doit rester ouvert, donc elle se dit à la main. Ignorer plutôt que refuser ferait d'un même champ une valeur tantôt lue tantôt jetée selon le demandeur — donc une valeur qu'un remaniement futur pourrait recommencer à honorer sans que rien ne le signale — et n'apporterait aucune tolérance utile, aucun client livré n'en déclarant.

**Ce que le journal en garde**, enfin : la classe du demandeur, les deux origines déclarées assainies, l'entrée visée et l'issue. Jamais le code, jamais sa longueur, jamais la graine — un code à usage unique est un secret au même titre qu'un mot de passe, et c'est le sens même de ce point 6.

### 6.3 Geste utilisateur obligatoire

**SidVault ne remplit jamais un formulaire au chargement de la page.** Il signale sa présence par une icône dans le champ ; le remplissage n'a lieu qu'après un clic ou un raccourci clavier.

Justification : le remplissage automatique permet à une page d'insérer un formulaire invisible, de le faire remplir par l'extension, puis d'en lire les valeurs en JavaScript, sans aucun signal visible. Cette attaque a touché plusieurs gestionnaires grand public. L'exigence d'un geste utilisateur la supprime entièrement.

C'est le seul point du design où de la friction est délibérément acceptée.

### 6.4 Détection des champs

Par fiabilité décroissante : attributs `autocomplete` standard, types d'input, motifs sur `name`/`id`, analyse de proximité visuelle. Un `MutationObserver` couvre les formulaires injectés dynamiquement, la navigation des applications monopage et le Shadow DOM.

**Réalité assumée :** cette partie ne sera jamais « terminée ». Connexions en deux étapes, champs masqués, formulaires reconstruits par des frameworks — c'est là que se concentrera l'essentiel de la maintenance. C'est la nature du problème, identique chez tous les gestionnaires.

### 6.5 Proposition d'enregistrement

Le script de contenu retient transitoirement les valeurs saisies et détecte la soumission : événement `submit`, et soumissions « molles » des applications monopage (disparition du champ mot de passe combinée à un changement de vue).

Trois cas :

| Situation | Comportement |
|---|---|
| Identifiant inconnu pour cette origine | Proposer la création |
| Identifiant connu, mot de passe différent | Proposer la **mise à jour**, jamais un doublon |
| Identifiant et mot de passe identiques | Silence total |

Aucun enregistrement silencieux, dans aucun cas.

### 6.6 TOTP

Après un remplissage réussi, si l'entrée porte un secret TOTP, l'extension propose le code à six chiffres pour le champ suivant. **Le code est calculé dans l'agent** ; le secret TOTP n'entre jamais dans le navigateur.

Et il est servi sous les **mêmes** règles d'origine que le mot de passe (§6.2 point 6) : la demande porte les deux origines, l'agent les vérifie pour son propre compte, et un refus est indistinguable de celui d'un remplissage. Que le code périme en trente secondes ne le rend pas moins secret — c'est lui, et non la graine, qui sert à se connecter.

---

## 7. Cycle de vie et verrouillage

### 7.1 Surface graphique de l'agent

L'agent possède une interface minimale en **Win32 pur, sans webview** : une icône de barre système, une **fenêtre de déverrouillage native**, et une **fenêtre native du kit de récupération**. Cette troisième surface n'est pas un ajout tardif — elle est imposée par la règle énoncée ci-dessous, que ce même paragraphe mandate quelques lignes plus bas, et l'énumération d'ouverture n'en comptait que deux par report d'une rédaction plus ancienne. Ces trois surfaces sont des **exemples de ce que la règle autorise**, jamais la définition de ce qu'elle autorise : la mise en garde de la fin de cette section vaut pour cette énumération-ci comme pour toutes les précédentes.

**La règle est un principe, non une énumération.** C'est l'application, à la saisie et à l'affichage, de la règle de classification du §5.2 point 3 :

> Ni le mot de passe maître, ni les octets du fichier-clé, ni la clé de récupération ne transitent jamais par un moteur de rendu web — dans aucun des deux sens.

C'est la contrainte réelle, et la seule. Si la saisie avait lieu dans la fenêtre Tauri, le mot de passe maître traverserait WebView2 et l'intérêt de toute l'architecture disparaîtrait. **La clé de récupération et le fichier-clé sont couverts par la même règle et plus fortement encore** : la clé de récupération ouvre le coffre **à elle seule**, sans mot de passe maître ni fichier-clé (§4.2), là où le mot de passe maître n'ouvre rien sans son second facteur. Le kit de récupération est donc rendu et imprimé par la surface native de l'agent, jamais par la fenêtre Tauri.

Conséquence directe sur `sidvault-ui`, qui est de classe `Renderer` : elle ne s'ouvre que sur un coffre déjà déverrouillé, ne voit jamais le mot de passe maître, ne reçoit jamais le fichier-clé ni la clé de récupération, et **ne demande pas le déverrouillage en portant des identifiants**. Pour faire déverrouiller un coffre, elle envoie à l'agent une requête lui demandant de faire apparaître sa propre fenêtre de déverrouillage native — un message qui ne porte aucun secret, dans aucun sens, et dont le refus ou l'acceptation n'apprend rien à un moteur web compromis. Le proxy, lancé par le navigateur et sans aucune surface de saisie, est soumis à la même règle et à d'autres en plus.

Les surfaces conformes sont, **à titre d'exemples et non de définition** : la fenêtre de déverrouillage native de l'agent ; l'icône de barre système qui la fait apparaître ; la fenêtre native du kit de récupération ; et une invite masquée dans un terminal, dans un processus client de classe `Terminal` qui ne linke aucun moteur de rendu web, n'affiche rien, ne conserve rien et transmet directement à l'agent par le pipe. Toute surface future se juge à ce même critère, jamais à son appartenance à cette liste.

**Corollaire sur le fichier-clé, à ne pas déduire de travers.** La règle ci-dessus porte sur les moteurs de rendu web, jamais sur l'agent lui-même. L'agent peut donc lire un fichier-clé que l'utilisateur vient de désigner dans **sa propre** fenêtre native, et c'est indispensable : cette fenêtre est la seule voie de déverrouillage d'un client de classe `Renderer` ou `Browser`, et sur une machine non enrôlée le keyslot 0 exige le fichier-clé. Ce qui reste interdit sans exception est autre chose, et se dit en deux phrases : aucun message du protocole ne porte de chemin de fichier entrant, et aucun client ne fait d'entrée-sortie sur le fichier-clé pour le compte de l'agent (`docs/j2a-spec.md` §1, `docs/j2b-spec.md` §5.3).

**Deux rédactions antérieures de ce paragraphe ont échoué, chacune à sa manière.** La première affirmait « ce sont les deux seuls endroits » : une énumération qui se prétend exhaustive devient un défaut au moment précis où le système gagne une pièce qu'elle ne mentionne pas, ce qui est arrivé dès l'apparition d'un cinquième composant. La seconde a corrigé cela en autorisant un « palier local » réunissant le client en ligne de commande **et** la fenêtre Tauri : elle a remplacé une énumération périmée par un axe faux — le lieu d'exécution — et autorisait de nouveau, à la lettre, un secret ouvrant le coffre à lui seul à entrer dans WebView2. Le critère est la capacité, jamais la localité.

**Le coût de cette lecture, énoncé plutôt que passé sous silence.** Un processus de plus détient transitoirement le mot de passe maître. Trois choses l'atténuent, et aucune ne le supprime : ce processus est soumis à la même vérification d'empreinte et à la même ACL que tout autre client du pipe (§5.2) ; le tampon de saisie est effacé dès la trame émise ; et l'invocation est un geste délibéré de l'utilisateur, jamais un lancement automatique. Ce qui reste interdit sans exception : le mot de passe maître en argument de ligne de commande, en variable d'environnement, dans un fichier, ou lu sur l'entrée standard — aucun déverrouillage non surveillé, dans aucun scénario.

### 7.2 États

| État | Contenu de la mémoire de l'agent | Sortie |
|---|---|---|
| **Aucun coffre** | rien | création d'un coffre |
| **Création en attente** | coffre construit en mémoire, clé de coffre et clé de récupération résidentes ; **rien écrit sur disque** | confirmation explicite (vers Déverrouillé), ou destruction (vers Aucun coffre) |
| **Verrouillé** | rien | machine enrôlée : mot de passe maître + Windows Hello (keyslot 2..n). Machine non enrôlée : mot de passe maître + fichier-clé (keyslot 0) |
| **Déverrouillé** | clé de coffre en mémoire verrouillée | — |
| **Verrouillé-session** | copie de la clé scellée par le TPM | Windows Hello seul |

**Cette table en comptait trois, et c'était une omission plutôt qu'un choix.** Les trois états historiques supposaient tous un coffre déjà existant : ni le premier lancement, ni le moment entre la construction du coffre et sa confirmation n'avaient d'état où se poser, alors que la seconde est précisément l'unique fenêtre de la vie d'un coffre où la clé de récupération existe sous forme lisible. Les deux états manquants ont été découverts et spécifiés par J2 ; ils sont repris ici pour que le document liant ne contredise plus le document lié. Leur comportement détaillé — et notamment le fait que `Création en attente` a son **propre** minuteur d'inactivité, plus court que le délai ordinaire — est en `docs/j2a-spec.md` §3.1, seule source normative.

L'état verrouillé-session offre une propriété utile : un malware qui vide la mémoire de l'agent n'obtient qu'un blob que seule la présence physique de l'utilisateur peut desceller.

**Quel déclencheur mène à quel état.** La règle est que **les déclencheurs automatiques mènent au verrouillage de session, les déclencheurs délibérés au verrouillage complet** :

| Déclencheur (§7.3) | État atteint | Nature |
|---|---|---|
| Inactivité | **Verrouillé-session** | automatique |
| Verrouillage de la station de travail | **Verrouillé-session** | automatique |
| Mise en veille et veille prolongée | **Verrouillé-session** | automatique |
| Verrouillage manuel | **Verrouillé** | délibéré |
| Fermeture de session (logoff) | **Verrouillé** | délibéré |
| Redémarrage du processus agent (§7.5) | **Verrouillé** | par construction |
| N'importe lequel des six déclencheurs ci-dessus, une déconnexion du client, ou l'expiration du minuteur propre à cet état, survenant en **Création en attente** | **Aucun coffre**, avec destruction de ce qui est en attente | rien à distinguer avant confirmation : aucun fichier coffre n'a jamais été écrit, donc rien n'est perdu |

**Une exception, et une seule, à la lecture de ce tableau.** Un verrouillage manuel reçu en `Création en attente` ne détruit ce qui est en attente que s'il provient d'un client de classe `Terminal` (§5.2 point 3) ; venant d'un `Renderer` ou d'un `Browser`, il est sans effet. La raison est que la clé de récupération n'est ni relisible ni réémise (§4.2, §4.8) : laisser la classe la moins privilégiée du système la faire disparaître par un seul message, sans confirmation ni geste, serait un déni de service irréversible. La règle complète, et la façon dont elle est rendue exprimable dans une machine à états écrite comme une fonction pure, sont en `docs/j2a-spec.md` §3 et §5.2.

Exiger le mot de passe maître après chaque fermeture de capot pousse l'utilisateur, sur un portable, vers un mot de passe maître court : c'est une régression de sécurité réelle, atteinte par l'ergonomie. Le blob scellé étant sûr au repos, l'exigence du §7.3 — la clé de coffre ne doit pas se trouver en RAM au moment où la veille prolongée écrit l'intégralité de la mémoire sur disque — est satisfaite sans verrouillage complet, puisque ce qui subsiste alors est un texte chiffré. La fermeture de session mène au verrouillage complet non pour une raison de sécurité différente, mais parce que le processus se termine : il n'y a plus de mémoire de processus où faire survivre un blob scellé.

Un réglage de configuration permet d'**exiger le verrouillage complet sur tous les déclencheurs**, pour l'utilisateur qui préfère une friction maximale. Il ne renforce rien — verrouillé-session, si le scellement fonctionne comme conçu, n'est pas un affaiblissement — il ne fait que substituer une friction à un confort.

**Nouvel artefact à gérer : le secret de machine scellé (§4.3).** L'enrôlement produit, en plus du coffre, un fichier chiffré distinct — le secret de machine de 32 octets, scellé par la clé NCrypt gated Hello. L'agent doit le garder à l'esprit comme un second fichier à côté du `.svault` :

- Il est **propre à cette machine** : il n'a de sens que sur celle qui l'a produit et n'est ni sauvegardé, ni synchronisé, ni copié avec le coffre — le faire circuler n'ouvrirait rien ailleurs, la clé NCrypt qui le déchiffre restant liée au TPM local.
- Sa perte (réinitialisation du profil Windows, remplacement du disque système, suppression accidentelle) **ne perd aucune donnée du coffre**. La machine redevient simplement non enrôlée et redemande le fichier-clé au prochain déverrouillage (§4.3) : une dégradation sûre par conception, pas une perte de données, et strictement moins grave qu'une perte du fichier-clé ou du mot de passe maître, seuls véritables cas couverts par le kit de récupération (§4.8).

**Second artefact local, propre à l'option « Windows Hello seul » (§4.3) : `hello.bin`.** Il contient le secret du keyslot `Hello` et son échéance, chiffrés par la clé publique d'une clé Passport, plus cette clé publique en clair (pour rescellement sans invite). Mêmes règles que le secret de machine scellé : propre à la machine, jamais sauvegardé ni exporté, sa perte rend seulement Hello indisponible. Il est sans effet sur l'état `Verrouillé-session` : quel que soit l'état verrouillé, la fenêtre native propose le geste tant que l'échéance n'est pas passée.

### 7.3 Déclencheurs de verrouillage

- Inactivité (défaut 10 minutes, réglable) via `GetLastInputInfo` — **et, dans le seul état `Création en attente`, un seuil propre et plus court (défaut 5 minutes, réglable dans des bornes)** : l'utilisateur y est debout devant une invite de confirmation, pas en train de travailler, et cet état est le seul à porter simultanément une clé de coffre et une clé de récupération résidentes (`docs/j2a-spec.md` §3.1)
- Verrouillage de la station de travail et fermeture de session (événements WTS)
- Verrouillage manuel depuis la barre système
- **Mise en veille et veille prolongée**

L'état atteint par chacun est donné par la table de routage du §7.2.

Ce dernier point est critique : `VirtualLock` protège du fichier d'échange, mais la veille prolongée écrit l'intégralité de la RAM sur disque quoi qu'il arrive. L'agent s'abonne aux notifications d'alimentation Windows et se verrouille **avant** la suspension.

### 7.4 Presse-papiers

Effacement automatique après 20 secondes. Les données copiées sont marquées avec les formats `ExcludeClipboardContentFromMonitorProcessing` et `CanIncludeInClipboardHistory=0`, sans quoi l'historique du presse-papiers de Windows — et sa synchronisation cloud si elle est active — archiverait les mots de passe en clair.

**Échec fermé à la pose des marqueurs.** Le texte entre dans le presse-papiers avant que ses marqueurs d'exclusion puissent y être posés : l'ordre est imposé par Win32. Si leur pose échoue, le presse-papiers est vidé immédiatement et l'appelant reçoit une erreur. Un secret déposé sans ses marqueurs serait archivé par l'historique de Windows et synchronisé vers le cloud, c'est-à-dire pire qu'un secret non copié.

**L'effacement se décide sur le contenu, jamais sur le numéro de séquence.** Il serait tentant de n'effacer que si `GetClipboardSequenceNumber` n'a pas bougé depuis la copie, afin de ne pas détruire ce que l'utilisateur aurait copié entre-temps. Ce compteur est inutilisable pour cela : tout moniteur de presse-papiers — gestionnaire d'historique, utilitaire de synchronisation, session RDP — le fait avancer en réagissant à notre propre écriture, sans que le contenu change. Mesuré sur une machine de développement ordinaire, il avait déjà changé lors de la relecture suivant immédiatement la copie. Un tel verrou ne se déclencherait donc presque jamais, et l'effacement automatique n'aurait été qu'une promesse.

Le processus d'effacement compare donc le contenu réel du presse-papiers au texte attendu, et n'efface qu'en cas d'égalité exacte. Il obtient ce texte par le **tube d'entrée standard** du processus détaché, jamais par sa ligne de commande : sous Windows, la ligne de commande d'un processus est lisible par tout processus du même utilisateur (`Win32_Process.CommandLine`), et un condensat du secret y serait tout aussi attaquable hors ligne.

**Si l'effacement ne peut pas être programmé**, l'utilisateur en est averti dans le même message que la copie, et sur le même flux — l'annonce n'est jamais émise avant que la programmation ait réussi. Rien n'est effacé sur une information incomplète : détruire un contenu que l'on n'a pas pu identifier ferait perdre à l'utilisateur ce qu'il venait de copier.

### 7.5 Démarrage, mise à jour, désinstallation

L'agent démarre à l'ouverture de session via un **raccourci dans le dossier Démarrage de l'utilisateur**, et démarre **verrouillé**.

**Pourquoi ce mécanisme plutôt qu'une tâche planifiée.** Une version antérieure de cette section prescrivait une tâche planifiée au niveau utilisateur, au motif qu'elle éviterait les droits administrateur « contrairement à une clé de registre `Run` ». Ce motif était faux : `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` n'exige pas plus de droits qu'une tâche planifiée, les trois mécanismes fonctionnant sous le seul compte de l'utilisateur. Le critère retenu est donc un autre : **la visibilité**. Un raccourci dans le dossier Démarrage se voit, se lit et se supprime depuis l'Explorateur, sans éditeur de registre ni planificateur de tâches. Pour un outil de sécurité, qu'un propriétaire puisse constater lui-même ce qui se lance avec sa session — et le retirer sans outil spécialisé — vaut mieux qu'un mécanisme plus élégant mais qu'il faut savoir aller chercher.

Le script d'installation n'exige aucun droit administrateur et ne touche jamais le `PATH` de la machine, seulement celui de l'utilisateur.

La fenêtre Tauri est lancée à la demande depuis l'icône de barre système ou un raccourci global ; son processus se termine à la fermeture de la fenêtre.

**Aucune mise à jour automatique**, l'engagement de zéro appel réseau étant absolu. Mises à jour manuelles ou par winget.

La désinstallation ne supprime **jamais** le fichier coffre ni ses sauvegardes.

---

## 8. Gestion d'erreurs

**Aucun secret dans un journal.** Garanti par les types, non par la vigilance : les types secrets implémentent `Debug` en `[REDACTED]`.

**Aucun vidage mémoire.** L'agent compile en `panic=abort` et s'exclut de Windows Error Reporting — un fichier de dump contiendrait la clé de coffre en clair. L'arbitrage est délibéré : un vidage mémoire porteur de la clé est irréversible, un redémarrage de l'agent coûte quelques secondes.

**Ce que `panic=abort` interdit, et ce qui le remplace.** `panic=abort` désactive le déroulement de pile pour tout le binaire : il n'existe donc **aucun isolement par connexion**. Une panique survenant en servant un client termine le processus entier, pas seulement la connexion fautive. Promettre à la fois `panic=abort` et une interception à la frontière du protocole serait promettre deux choses incompatibles.

La discipline réelle est donc autre : **le codec du protocole doit être total sur n'importe quelle suite d'octets, propriété prouvée par fuzzing**, exactement comme le parseur de coffre l'est déjà (§9). Une panique qui survient malgré tout est un bug, et l'arrêt du processus est la réaction correcte — pas un incident à absorber silencieusement.

**Coffre corrompu.** L'échec d'authentification AEAD est distingué d'un mauvais mot de passe (contexte local, aucun oracle exploitable). En cas de corruption avérée, l'application signale que des sauvegardes horodatées existent (§4.6) et que le coffre peut en principe être restauré. **Ce que J2 livre réellement à ce sujet, et ce qu'il ne livre pas encore**, est précisé en `docs/j2a-spec.md` §2.5.1 : la restauration guidée — choisir une sauvegarde, fournir la clé de récupération du keyslot 1 — est un parcours différé à J3, pas encore un bouton que J2 expose.

**Tentatives échouées.** Temporisation exponentielle, persistée sur disque pour survivre à un redémarrage. Pas de blocage définitif : sans serveur, un verrouillage permanent ne ferait que priver l'utilisateur de ses propres mots de passe.

**Messages destinés à des humains.** Le projet étant public : « Le fichier coffre a été modifié ou endommagé depuis la dernière ouverture », et non un code d'erreur système.

---

## 9. Stratégie de test

Développement en TDD : test avant code.

**Vecteurs de référence.** Argon2id, XChaCha20-Poly1305, HKDF-SHA256 et TOTP testés contre les vecteurs officiels de leurs RFC. L'objet n'est pas de douter des crates mais de vérifier qu'elles sont *appelées* correctement, là où se logent l'essentiel des bugs cryptographiques réels.

**Tests par propriétés** (`proptest`) sur `sidvault-core` :
- tout coffre chiffré puis déchiffré redonne l'original ;
- toute modification d'un octet du fichier est détectée ;
- un changement de mot de passe maître préserve intégralement le contenu ;
- un renouvellement de clé de récupération le préserve aussi, et laisse le mot de passe maître intact ;
- l'ancien facteur, dans les deux cas, cesse d'ouvrir le coffre ;
- l'ajout et la révocation de keyslots n'altèrent pas les autres.

**Fuzzing du parseur** (`cargo-fuzz`). Le fichier coffre peut avoir été trafiqué : son parseur doit traiter n'importe quelle suite d'octets sans panique ni débordement.

**Corpus de compatibilité de format.** Des fichiers coffre de référence par version du format, versionnés dans le dépôt, qui doivent toujours s'ouvrir. Protection contre le pire bug possible du projet : une mise à jour rendant les coffres illisibles.

**Table de décision anti-phishing.** Suite de tests la plus précieuse du projet : un tableau exhaustif de cas d'origine avec la décision attendue. Chaque règle de la section 6.2 y devient une ou plusieurs lignes — sous-domaines, suffixes publics, homographes punycode, ports, schémas, iframes tierces, `example.com.evil.net`.

**Intégration IPC.** Tests de bout en bout sur un vrai named pipe, incluant les cas de rejet (binaire non conforme, message malformé, requête de secret sans origine valide).

**Extension.** Corpus de pages de test et pilotage Playwright pour la détection de champs et la proposition d'enregistrement.

**Chaîne d'approvisionnement.** `cargo-audit` et `cargo-deny` en intégration continue, `Cargo.lock` versionné, nombre de dépendances tenu au minimum, revue explicite de toute nouvelle dépendance. Pour un gestionnaire de mots de passe, une crate compromise est une menace au moins aussi crédible qu'une faille du code propre au projet.

---

## 10. Périmètre

### v1 — inclus

- Coffre chiffré : création, déverrouillage, verrouillage, changement de mot de passe maître
- Keyslots : fichier-clé, clé de récupération, enrôlement de machine par TPM
- Kit de récupération imprimable, et son renouvellement quand il est perdu (§4.8)
- Entrées de type identifiant et note sécurisée
- Secrets TOTP et génération de codes
- Générateur de mots de passe et de phrases de passe
- Recherche, dossiers, tags
- Sauvegardes automatiques avec rotation
- Extension Chromium (Chrome, Edge et Opera, extension unique) : autofill sur geste, proposition d'enregistrement, remplissage TOTP. **Firefox est une cible secondaire** : le code de l'extension est partagé, mais l'enregistrement du manifeste de native messaging et quelques API diffèrent. Portage validé après que la cible Chromium soit stable, dans le v1 si le temps le permet, en v1.1 sinon.
- Verrouillage automatique et gestion du presse-papiers

### v1.1 — priorité immédiate après le v1

- **Import depuis d'autres gestionnaires** (Bitwarden, 1Password, KeePass, Proton Pass, Chrome). Sans lui, la migration se fait entrée par entrée, ce qui en pratique empêche l'abandon effectif de l'outil précédent. Écarté du v1 à la demande de l'utilisateur, mais identifié comme le premier manque à combler.

### Ultérieur

- Cartes bancaires et identités, avec autofill des formulaires de paiement
- Second facteur matériel (YubiKey) en keyslot supplémentaire — **couche format/crypto livrée et testée** (`KeyslotKind::PasswordYubikey`, `docs/format-svault.md` §3.1) : le sel du slot double comme défi challenge-response, la réponse HMAC-SHA1 s'incorpore à Argon2id exactement comme le fichier-clé ou le secret machine. **La communication avec le périphérique reste entièrement non implémentée** — aucun code de ce dépôt ne parle à un YubiKey physique. Écarté volontairement de ce cycle : les deux crates Rust existants pour le challenge-response YubiKey (`challenge-response`, `yubikey-hmac-otp`) dépendent de libusb, qui sur Windows exige de remplacer le pilote HID natif du périphérique par WinUSB via Zadig (droits admin, outil tiers, casse la fonction clavier OTP tant qu'actif) — incompatible avec l'installation à faible friction du projet. Une implémentation correcte demanderait d'écrire l'appel HID natif (`hidapi`/`HidD_*`) soi-même plutôt que de s'appuyer sur un crate existant ; aucun matériel de test n'était disponible pour valider empiriquement ce travail dans cette session, d'où la décision de livrer uniquement la partie vérifiable sans périphérique.
- Durcissement P2 restant : durcissement anti-débogage (le jeton restreint et les protections anti-injection sont livrés, voir §2)
- Passkeys / WebAuthn
- Autres plateformes

### Explicitement exclu

- Synchronisation native, compte utilisateur, backend
- Tout appel réseau, y compris télémétrie, vérification de mise à jour et récupération de favicons
- Coffres cachés et déni plausible
- Questions secrètes ou tout autre chemin de récupération sans secret

---

## 11. Séquencement d'implémentation

Le v1 couvre six composants et dépasse la taille d'un plan d'implémentation unique. Il se découpe en cinq jalons, chacun donnant lieu à son propre plan et à son propre cycle de développement. Chaque jalon est fonctionnel et testable seul.

| Jalon | Contenu | Critère de fin |
|---|---|---|
| **J1 — `sidvault-core`** | Crypto, keyslots, format de fichier, modèle de données, générateur, TOTP | Un coffre se crée, se chiffre, se déchiffre et se modifie via des tests. Fuzzing et vecteurs de référence au vert. |
| **J2 — `sidvault-agent`** | Processus résident, machine à états de verrouillage, named pipe, sauvegardes, fenêtre de déverrouillage Win32, barre système, **kit de récupération natif**, **enrôlement de machine** | L'agent démarre à l'ouverture de session, se déverrouille, se verrouille sur tous les déclencheurs, et répond au pipe. |
| **J3 — `sidvault-ui`** | Interface Tauri : liste, recherche, création et édition, générateur, TOTP, consultation des machines enrôlées | Le coffre est pleinement utilisable sans navigateur. |
| **J4 — `sidvault-proxy` + extension** | Native messaging, règles d'origine, détection de champs, autofill sur geste | L'autofill fonctionne sur un corpus de sites réels. La table anti-phishing est au vert. |
| **J5 — proposition d'enregistrement et distribution** | Détection de soumission, création et mise à jour d'entrées, installeur, manifeste d'empreintes | Installation propre sur une machine vierge, cycle complet de bout en bout. |

**J2 est découpé en deux sous-jalons**, selon un critère unique et vérifiable : la nécessité d'une session Windows interactive réelle. **J2a** — cycle de vie du fichier, machine à états, serveur de pipe, protocole et client en ligne de commande — se vérifie entièrement sans bureau interactif (`docs/j2a-spec.md`). **J2b** — Windows Hello et scellement TPM, icône de barre système, fenêtre de déverrouillage native, impression du kit de récupération, notifications réelles de session et d'alimentation, presse-papiers — l'exige (`docs/j2b-spec.md`).

**Pourquoi le kit de récupération et l'enrôlement de machine sont en J2b et non en J3.** Une première version de cette table les rangeait dans J3, avec le reste de l'interface Tauri. La règle de classification du §5.2 point 3 l'exclut : le kit porte la clé de récupération, l'enrôlement porte le mot de passe maître, et `sidvault-ui` est de classe `Renderer`. Les deux sont donc rendus et exécutés par la surface native de l'agent. J3 conserve ce qui n'appelle aucun de ces secrets — notamment la consultation de la liste des machines enrôlées, et le renvoi de l'utilisateur vers la surface native pour les gestes qui, eux, en appellent.

L'ordre est contraint par les dépendances : J1 est requis par tout le reste, J2 par J3 et J4, J4 par J5. J1 est le seul jalon dont une erreur serait coûteuse à corriger après coup, ce qui justifie l'effort de test qui lui est consacré.

---

## 12. Engagements liés à l'open source

- **Zéro appel réseau, vérifiable en quelques minutes par un auditeur.** C'est ce qui rend la promesse crédible.
- **Format de fichier documenté publiquement**, accompagné d'un script de déchiffrement de référence autonome. Personne ne doit dépendre du binaire du projet pour récupérer ses propres mots de passe.
- **Builds reproductibles**, permettant de vérifier que le binaire publié correspond au code publié.
- **Sécurité par conception publique.** Rien dans ce design ne repose sur le secret du code.

---

## 13. Exigences reportées à un jalon ultérieur

Un jalon découvre parfois une exigence déjà **décidée** — pas une question ouverte, pas une préférence — mais que rien dans le jalon courant ne peut satisfaire, faute d'une spécification qui n'existe pas encore pour le composant concerné. La consigner dans les « décisions restant à prendre » du §14 la présenterait à tort comme non tranchée ; ne pas la consigner du tout la laisserait se perdre entre deux documents. Cette section existe pour que ce ne soit plus le cas : chaque ligne porte l'exigence, son origine (où et pourquoi elle a été découverte) et le jalon dont le critère de fin devra la satisfaire.

| Exigence | Origine | Jalon qui doit la satisfaire |
|---|---|---|
| ~~Le mode développement du manifeste d'empreintes doit devenir inatteignable depuis une installation réelle~~ — **close.** `scripts/install.ps1` écrit désormais `clients.manifest.toml` (trois entrées — `sidvault.exe`, `sidvault-ui.exe`, `sidvault-proxy.exe` — jamais `sidvault-testclient.exe`) sous `%ProgramFiles%\SidVault`, à partir du hachage SHA-256 des binaires **réellement copiés**, pas des sources. `crates/sidvault-agent/src/manifest.rs::resolve` choisit le mode exactement comme §4.2.1 le prescrit : un manifeste installé prévaut dès qu'il existe **et** que l'agent tourne lui-même depuis la racine installée (comparaison par composants de chemin, réutilisant `crate::verify::chemin_est_sous` plutôt qu'une seconde version) — résolue via `SHGetKnownFolderPath`, jamais la variable d'environnement `ProgramFiles`, qu'un processus qui lance l'agent choisit librement pour son enfant. Un manifeste installé malformé fait échouer le démarrage plutôt que de dégrader silencieusement vers le mode développement. Testé : aller-retour du format TOML, rejet de chaque forme d'entrée invalide (nom inconnu, classe incohérente, empreinte majuscule ou de mauvaise longueur, TOML illisible), et un test dédié qui fait lire à `ClientManifest::load_installed` la sortie **exacte** de la fonction PowerShell du script — le seul lien entre les deux étant ce test, faute de code partagé entre PowerShell et Rust. Non vérifiable de bout en bout dans cette session (aucune session administrateur disponible pour exécuter l'installeur réel) — voir aussi §5.2 pour l'arbitrage `%ProgramFiles%` lui-même, déjà livré et vérifié séparément. | `docs/j2a-spec.md` §4.2.1 : l'exigence y était déjà écrite en toutes lettres, restait sans producteur avant cette livraison. | **Close** |
| ~~Le chemin de création de coffre par le CLI doit être explicitement verrouillé derrière un indicateur de développement~~ — **close, satisfaite autrement que prévu.** `docs/j2a-spec.md` §6.5 anticipait une architecture où `sidvault init` enverrait `CreateVault` à l'agent par le pipe, qui construirait le coffre et rendrait lui-même le kit dans sa propre fenêtre native ; ce chemin-là aurait effectivement dû rester temporaire. **Ce n'est pas l'architecture livrée.** `sidvault init` construit le coffre lui-même (classe `Terminal`, mode direct — `crates/sidvault-cli/src/commands/init.rs`, même schéma que `change-mot-de-passe`) et affiche le kit dans **sa propre** fenêtre native (`crates/sidvault-cli/src/recovery_kit/window.rs`), sans jamais passer par l'agent ni par le pipe. `CreateVault` et `ConfirmVaultCreation` n'ont jamais été implémentés dans `sidvault-proto` — l'architecture a été simplifiée en cours de route plutôt que suivie à la lettre. Le chemin « temporaire » que ce paragraphe visait à verrouiller n'existe donc pas dans le code livré : il n'y a rien à verrouiller derrière un indicateur de développement. | `docs/j2a-spec.md` §6.5 ; divergence constatée en relisant le code livré à l'occasion d'une revue de sécurité. | **Close** |
| ~~Un chemin de création de coffre réservé à personne, sur une surface native de l'agent~~ — **close, satisfaite autrement que prévu.** Les deux propriétés substantielles que ce point visait sont déjà tenues par ce qui est livré : la création ne touche jamais `sidvault-ui` (classe `Renderer`), et reste réservée à un processus natif de classe `Terminal` qui ne linke aucun moteur de rendu web — exactement les deux garanties de §5.2 point 3 citées ici. Que ce processus soit `sidvault` (CLI) plutôt qu'un futur mode natif de `sidvault-agent` ne relâche aucune des deux : le CLI *est* la classe `Terminal`, au même titre que l'agent l'est pour ses propres fenêtres. Aucun jalon supplémentaire n'est nécessaire pour que ce point d'entrée existe : il existe déjà, livré, sans indicateur de développement, depuis avant ce constat. | Découvert en fermant `docs/j2b-spec.md` §8.4, sur l'hypothèse alors correcte que seul l'agent pourrait un jour porter ce point d'entrée ; l'architecture livrée a depuis pris une autre voie sans que cette ligne soit mise à jour. | **Close** |
| **La résolution d'un fichier `vault.svault.conflict-<horodatage>` doit devenir accessible à un utilisateur** — le lister, l'ouvrir, comparer son contenu au coffre courant, en appliquer ou en abandonner les changements. Aujourd'hui J2a l'écrit, en nomme le fichier dans l'erreur, et l'y laisse : rien de plus, et c'est délibéré. | Découvert en relisant `docs/j2a-spec.md` §2.4 et §5.3, qui renvoyaient tous deux le lecteur à des sections ne traitant pas le sujet. Ce que J2a fait exactement est désormais écrit en toutes lettres en §2.4. | **J3** — même jalon et même raison que la restauration guidée ci-dessus : appliquer un fichier de conflit écrase un coffre par un autre, et cela exige une interface qui montre ce qu'elle va écraser, pas un appel de pipe scriptable. |
| **La restauration guidée d'un coffre depuis une sauvegarde, et le déverrouillage par la clé de récupération du keyslot 1** doivent devenir réellement accessibles à un utilisateur — aujourd'hui, `Unlock` n'accepte qu'un mot de passe maître accompagné d'un fichier-clé ou de Windows Hello, et aucun message ne liste ni ne sélectionne une sauvegarde. **Accessible en ligne de commande depuis** : `sidvault lister-sauvegardes` / `restaurer-sauvegarde` (opèrent sur les fichiers, sans passer par le protocole du pipe) et `sidvault reinitialiser-mot-de-passe` (ouvre le coffre par la clé de récupération, `crates/sidvault-cli/src/commands/recovery_reset.rs`). Ce n'est pas la surface *guidée* que ce paragraphe visait — pas de comparaison visuelle d'une sauvegarde avant de l'appliquer, pas de sélection à la souris — mais le trou qu'il décrivait (« aucune porte de sortie ») est refermé pour quiconque a un terminal. **La restauration est désormais aussi dans `sidvault-ui`** : Paramètres et écran d'accueil, liste datée, confirmation dans une boîte de dialogue native que la page ne peut pas valider, verrouillage de l'agent avant l'écriture, puis `sidvault restaurer-sauvegarde` lancé depuis le répertoire de la fenêtre (`crates/sidvault-ui/src/sauvegardes.rs`). Le déverrouillage par la clé de récupération reste en ligne de commande. | Découvert en relisant `docs/j2a-spec.md` §2.5 lors de la clôture des défauts importants du jalon J2 : le keyslot 1 existe dans le format depuis J1 et le kit imprimé en fait la promesse, sans qu'aucun chemin protocolaire ne le rende joignable. Détaillé en `docs/j2a-spec.md` §2.5.1. | **J3** pour la surface guidée elle-même ; le CLI livre l'accès de base sans attendre ce jalon |

---

## 14. Décisions restant à prendre

Ces points n'ont aucun effet sur l'architecture et seront tranchés au moment de la publication :

- **Licence.** GPLv3 recommandée (comme KeePassXC et Bitwarden), afin qu'aucun fork propriétaire modifié ne puisse être redistribué sans son code source.
- **Distribution.** SmartScreen affichera un avertissement tant que le binaire n'a pas acquis de réputation. Contournements possibles ultérieurement : publication via winget, ou Azure Trusted Signing (~10 $/mois, accessible aux particuliers).
- **Langue du dépôt.** La présente spécification est en français. Une publication internationale supposera une traduction du README, de la documentation de format et des messages d'interface.
