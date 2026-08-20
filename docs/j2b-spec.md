# SidVault — Spécification du jalon J2b

**Date :** 2026-08-17
**Statut : document de planification, partiellement livré et jamais réécrit.** Voir « État réel » ci-dessous.
**Portée :** la part de `sidvault-agent` qui exige une session Windows interactive réelle
**Document liant :** `docs/design.md`. Prérequis : `docs/j2a-spec.md`.

> ## État réel de ce jalon
>
> Comme `docs/j2a-spec.md`, ce document est la spécification écrite **avant**
> l'implémentation, conservée pour son raisonnement et non réécrite au fil des
> livraisons. **Là où il contredit le code, le code a raison**, et
> `docs/design.md` est le document tenu à jour.
>
> **Livré** : la fenêtre de déverrouillage native, l'icône de barre système,
> l'agent qui ferme lui-même la console que Windows lui crée.
>
> **La fenêtre du kit de récupération et son impression sont livrées, mais pas
> dans l'agent.** Elles vivent dans `sidvault-cli` (`crates/sidvault-cli/src/
> recovery_kit/`), appelées par `sidvault init` en mode direct — pas dans
> `sidvault-agent` comme ce document et §8 le prévoyaient. `CreateVault` et
> `ConfirmVaultCreation` (`docs/j2a-spec.md` §6.5) n'ont jamais été
> implémentés ; l'architecture livrée simplifie la création de coffre en un
> processus `Terminal` unique plutôt qu'un aller-retour par le pipe. §8
> ci-dessous décrit donc une conception abandonnée, conservée pour son
> raisonnement — voir `docs/design.md` §13 pour l'état à jour des deux
> exigences que cette divergence fermait.
>
> **Non livré, et bloqué sur une mesure** : tout ce qui touche Windows Hello et
> le TPM. La §14 de ce document énumère des sondes à exécuter sur une machine
> réelle ; celle qui compte — `ui-policy` — demande si Windows exige un geste
> Hello pour **chiffrer** avec une clé TPM ou seulement pour **déchiffrer**.
>
> Ce n'est pas une formalité. Si un geste est exigé pour chiffrer, l'agent
> devrait réclamer une empreinte **au moment où l'utilisateur quitte son
> bureau**, ce qui est absurde, et le verrouillage de session sur clé TPM
> s'effondre en tant que mécanisme. Or la relecture a établi que c'est la seule
> défense que ce projet revendique contre un vidage mémoire complet. Une réponse
> défavorable est donc une ligne du modèle de menace à réécrire, pas une
> fonctionnalité à ajuster — et c'est pour cela qu'aucune ligne de code Hello
> n'a été écrite sur la foi d'une hypothèse.
>
> Cette sonde exige un geste biométrique ou un code PIN, donc une personne
> devant la machine. Elle ne peut pas être automatisée.

---

## 1. Contexte et frontière

J2a a livré un agent complet mais aveugle et muet : il possède le fichier, la machine à états, le pipe et le protocole, mais il ne voit aucun geste de l'utilisateur, ne reçoit aucun événement du système, et n'a aucune surface graphique. J2b lui donne ces trois choses.

**Ce que J2b construit :**

- l'enrôlement de machine et le descellement du secret par Windows Hello et le TPM, via NCrypt (§3) ;
- le mécanisme réel de l'état **Verrouillé-session** (§4) ;
- les trois surfaces graphiques natives de l'agent, seules conformes au critère de capacité du document liant §7.1 : la fenêtre de déverrouillage native (§5), l'icône de barre système (§6) et la fenêtre du kit de récupération (§8) ;
- les producteurs réels des événements de session et d'alimentation (§7) ;
- le rendu et l'impression du kit de récupération (§8) ;
- l'hygiène du presse-papiers (§9) ;
- la vérification du démarrage automatique (§10).

**Ce que J2b ne réécrit pas.** La machine à états de J2a est une fonction pure ; J2b fournit les *producteurs* d'événements qui l'alimentent, sans jamais faire de logique de décision dans le code Win32 lui-même. Le seul point d'extension que J2a a explicitement laissé ouvert est le calcul de la sortie autorisée pour l'état Verrouillé-session — aujourd'hui identique à Verrouillé faute de TPM branché. J2b le remplit, et ne touche à rien d'autre de la machine à états.

**Un principe hérité, à poser d'emblée : l'agent n'est jamais réellement sans fenêtre.** Il lui faut un handle de fenêtre dès le premier instant, pour trois raisons indépendantes — l'icône de barre système en exige un comme destinataire des messages de clic, l'abonnement aux notifications de session en exige un, et l'invite Windows Hello a besoin d'un parent. Ce n'est donc pas un agent sans fenêtre, mais un agent dont l'unique fenêtre ne s'affiche jamais tant qu'elle ne sert pas de fenêtre de déverrouillage.

---

## 2. Nature de ce document

Aucun des mécanismes Windows décrits ici n'a été vérifié empiriquement sur une machine réelle à la date de rédaction. Une conception de ce projet a déjà été abandonnée pour avoir reposé sur une hypothèse d'API non vérifiée — la dérivation d'un secret à partir d'une signature Windows Hello, écartée avant toute implémentation (`docs/design.md` §4.3). La §14 énumère les vérifications qui doivent précéder l'écriture du code de production, chacune avec son repli. **Aucune ligne de code de production ne doit être écrite contre une hypothèse de la §14 avant que la sonde correspondante ait rendu son verdict.**

---

## 3. Enrôlement de machine et descellement

### 3.1 Ce qui est déjà tranché et ne doit pas être rouvert

Le mécanisme du secret *dérivé* d'une signature Hello a été écarté et ne doit plus être retenté (`docs/design.md` §4.3). Le mécanisme retenu est un secret *scellé*, jamais dérivé :

- un secret de machine de 32 octets est tiré du CSPRNG système à l'enrôlement, exactement comme le fichier-clé ;
- une clé RSA capable de **déchiffrer** est créée par `NCryptCreatePersistedKey` sur `MS_PLATFORM_CRYPTO_PROVIDER` — CNG/NCrypt, Win32 direct, adossé au TPM ;
- la clé privée est verrouillée derrière Windows Hello en posant `NCRYPT_UI_POLICY_PROPERTY` à sa création : toute opération sur la partie privée déclenche l'invite biométrique ou PIN ;
- le secret de machine est chiffré par cette clé et le texte chiffré est écrit dans un fichier à côté du coffre ;
- au déverrouillage, ce fichier est déchiffré par la même clé — ce qui redemande Hello — pour restituer le secret, qui alimente le keyslot 2..n exactement comme avant : ni le format du keyslot ni sa dérivation ne changent, seule la provenance du secret change.

Ce mécanisme est déterministe **par construction** : déchiffrer un texte chiffré fixe avec une clé fixe produit toujours le même résultat, contrairement à signer, où faire varier le résultat d'un appel à l'autre est un choix d'implémentation légitime.

### 3.2 Nommage et portée de la clé

La clé persistée survit aux redémarrages du processus — elle vit dans le magasin de clés du profil utilisateur, indépendant du cycle de vie de l'agent. **Son nom est dérivé de l'identifiant unique du coffre**, déjà présent dans l'en-tête `.svault` : `SidVault\Machine\<vault_id-du-coffre>`, l'hexadécimal des 32 octets aléatoires de `vault_id` (`docs/format-svault.md` §2) — **pas un UUID** : le format ne définit ni version ni variante RFC 4122, seulement 256 bits bruts, et parler d'UUID suggérerait à tort une structure qu'il n'a pas. Sans cette portée, un coffre recréé ou un second coffre se disputeraient la même clé et le second enrôlement écraserait silencieusement le premier. Coût si ce choix est faux : un renommage de constante, pas une migration de format.

Le fichier scellé est `machine.sealed`, dans le répertoire du coffre (`docs/j2a-spec.md` §2.1), écrit avec la même discipline d'écriture atomique que le coffre mais par son propre chemin de code, jamais par le pipeline de rotation — précisément pour qu'il ne puisse pas s'y glisser par réutilisation. Il n'est ni sauvegardé, ni synchronisé, ni copié : le faire circuler n'ouvrirait rien ailleurs, la clé NCrypt qui le déchiffre restant liée au TPM local.

### 3.3 Flux d'enrôlement

L'enrôlement est une opération de gestion de keyslot : elle exige un coffre déjà déverrouillé et un geste physique de l'utilisateur. Elle passe par le message `AddKeyslot` du protocole de J2a avec des identifiants de machine — **aucun message nouveau n'est introduit** : ce message existe déjà et répond `NotYetSupported` jusqu'à ce jalon.

**D'où l'enrôlement peut être déclenché, et d'où il ne peut pas l'être.** Le keyslot de machine est dérivé de (mot de passe maître + secret de machine) : `AddKeyslot` porte donc le mot de passe maître, ce qui le réserve à la classe `Terminal` (`docs/j2a-spec.md` §4.3, `docs/design.md` §5.2 point 3). L'enrôlement se déclenche donc depuis la **surface native de l'agent** — entrée du menu de l'icône de barre système, qui ouvre la fenêtre native pour la saisie du mot de passe maître — ou depuis un client `Terminal`. **Il ne peut pas être déclenché par `sidvault-ui`**, qui linke un moteur de rendu web : l'interface graphique de J3 peut afficher l'état d'enrôlement de la machine et renvoyer l'utilisateur vers l'icône de barre système, jamais transmettre elle-même le mot de passe maître. C'est la même règle, et pour la même raison, que celle qui interdit à cette interface de rendre le kit de récupération (§8.1).

L'agent exécute ensuite tout dans son propre processus :

1. ouverture du fournisseur de plateforme, `NCryptCreatePersistedKey` avec le drapeau d'écrasement — délibéré : un ré-enrôlement doit pouvoir remplacer proprement une clé orpheline sans nettoyage manuel préalable ;
2. pose de la longueur de clé (2048) et de `NCRYPT_UI_POLICY_PROPERTY`, avec un titre et un texte de confirmation en français ;
3. pose de `NCRYPT_WINDOW_HANDLE_PROPERTY` sur la fenêtre cachée de l'agent, pour que l'invite Hello soit correctement parentée plutôt qu'orpheline ;
4. finalisation de la clé ;
5. tirage du secret de machine et chiffrement par RSA-OAEP — 32 octets face à une limite pratique de l'ordre de 245 ;
6. écriture atomique de `machine.sealed` ;
7. ajout du keyslot 2..n dérivé de (mot de passe maître + secret de machine) par Argon2id, format inchangé.

Le mot de passe maître reste exigé au quotidien même sur machine enrôlée : sans lui, le vol de l'ordinateur suffirait à ouvrir le coffre, ce qui violerait P1.

**Point à vérifier avant d'écrire ce flux** (§14.1) : la finalisation de la clé déclenche-t-elle déjà une invite Hello — auquel cas un geste biométrique est demandé dès la création, avant tout déverrouillage — ou seulement la première opération sur la partie privée ? Les deux comportements sont acceptables pour la conception, mais l'attente affichée par l'interface doit anticiper lequel se produit.

### 3.4 Hello indisponible, et annulation

Deux cas distincts, à ne confondre ni dans le code ni dans les messages :

- **Hello indisponible** — aucun geste PIN ou biométrique provisionné, politique d'entreprise, ou fournisseur inaccessible. Repli automatique et **signalé** sur fichier-clé obligatoire à chaque déverrouillage. Jamais de dégradation silencieuse : l'entrée d'enrôlement reste visible dans le menu de l'icône, l'action échoue avec un message explicite (« Windows Hello n'est pas configuré sur cette session Windows »).
- **Annulation par l'utilisateur** pendant l'invite. L'opération échoue proprement : aucun keyslot ajouté, aucun fichier scellé écrit — l'ordre des opérations du §3.3 écrit le fichier *après* le chiffrement réussi, il n'y a donc rien à nettoyer. **Une annulation Hello n'alimente jamais le compteur de tentatives échouées** : ce compteur protège contre l'essai d'un secret, et une annulation n'en est pas un. Coût si ce choix est faux : un attaquant sans le geste physique pourrait multiplier les tentatives d'enrôlement sans déclencher la temporisation — négligeable, l'enrôlement exigeant déjà un coffre déverrouillé, donc un attaquant capable d'y parvenir a déjà franchi la barrière la plus coûteuse.

### 3.5 Descellement, et enrôlement rompu

Au déverrouillage sur machine enrôlée : ouverture de la clé par son nom déterministe, pose du handle de la **fenêtre de déverrouillage elle-même** comme parent de l'invite — pas la fenêtre cachée générique, pour que l'invite apparaisse au-dessus de la fenêtre où l'utilisateur vient d'agir — lecture du fichier scellé, déchiffrement, combinaison avec le mot de passe maître saisi, Argon2id, tentative sur le keyslot de machine.

**Échec d'ouverture de la clé** — TPM réinitialisé, profil réinstallé, clé introuvable — **ou fichier scellé absent ou illisible.** Traitement identique dans les deux cas, et il n'est pas nécessaire de les distinguer dans l'interface : repli sur le keyslot 0 (mot de passe maître + fichier-clé) pour cette session, et signalement au prochain lancement — pas dans la fenêtre de déverrouillage, qui reste minimale. Le signalement peut être porté par l'interface graphique de J3, mais l'action « Réparer l'enrôlement » qu'il propose ne relance pas le flux du §3.3 elle-même : elle renvoie à l'entrée d'enrôlement du menu de l'icône de barre système, seule surface autorisée à recevoir le mot de passe maître (§3.3). C'est exactement ce que le document liant décrit déjà : la machine redevient simplement non enrôlée, une dégradation sûre par conception, jamais une perte de données.

**Le keyslot orphelin n'est jamais révoqué automatiquement en arrière-plan.** La révocation est elle-même une opération sensible qui attend un geste physique, même quand elle est inerte : un keyslot qu'aucun secret ne peut plus déchiffrer est aussi inoffensif qu'absent.

### 3.6 Désenrôlement

Depuis la surface native de l'agent ou depuis un client `Terminal`, coffre déverrouillé, geste explicite. Le désenrôlement passe par `RemoveKeyslot`, réservé à la classe `Terminal` (`docs/j2a-spec.md` §4.3) : il ne porte pourtant aucun des trois secrets protégés, et sa réservation tient à ce qu'il est irréversible et qu'aucune ré-authentification fraîche ne le précède encore (`docs/j2a-spec.md` §10 point 1, §16 point 5 ci-après) — pas à ce qu'il exposerait. L'agent supprime la clé NCrypt — ce qui libère la ressource TPM sans exiger de geste Hello, la suppression n'étant pas une opération sur la partie privée protégée par la politique — supprime `machine.sealed`, et révoque le keyslot correspondant, ce qui ne réchiffre pas le coffre. Un coffre déverrouillé par n'importe quel autre keyslot peut désenrôler celui-ci : révoquer un keyslot n'exige pas le secret de ce keyslot, seulement un accès déjà déverrouillé.

---

## 4. L'état Verrouillé-session

### 4.1 Le mécanisme

Verrouillé-session n'est pas un rejeu du scellement du secret de machine. C'est un **second usage de la même infrastructure NCrypt, appliqué à un objet différent** : au lieu de sceller une fois un secret de machine à l'enrôlement, l'agent scelle **la clé de coffre elle-même** à chaque transition vers un verrouillage automatique.

1. Sur le déclencheur, l'agent chiffre les 32 octets de la clé de coffre avec la **partie publique** de la clé NCrypt de cette machine. Une opération sur la partie publique n'a en principe pas besoin d'invoquer la politique liée à Hello, documentée comme gardant les opérations sur la partie **privée** — **mais ce point précis n'est pas confirmé pour ce fournisseur et doit être sondé (§14.1).**
2. Le texte chiffré remplace la clé en mémoire, et la clé en clair est explicitement effacée : le coffre déverrouillé est détruit exactement comme pour un verrouillage complet. Sans cette étape, conserver à la fois le clair et le scellé annulerait tout l'intérêt de l'opération.
3. Au réveil, le déchiffrement par la partie privée — qui déclenche Hello — redonne la clé de coffre, sans repasser ni par le mot de passe maître ni par Argon2id.

**Le blob scellé ne quitte jamais la mémoire du processus.** À la différence du secret de machine, il n'est jamais écrit sur disque : un redémarrage de l'agent — plantage, mise à jour, fermeture de session — doit toujours retomber sur un déverrouillage complet. L'écrire créerait un second artefact sensible à gérer pour un bénéfice marginal. Coût si ce choix est faux : un utilisateur dont l'agent redémarre pendant que l'écran est verrouillé retrouve un déverrouillage complet plutôt qu'un simple geste — une gêne ponctuelle, aucune perte de sécurité ni de données.

### 4.2 Routage des déclencheurs

**Le routage n'est pas redéfini ici. Il est fixé par `docs/j2a-spec.md` §3.2, qui en est la seule source, et cette section s'y réfère plutôt que d'en reproduire la table.** La rédaction précédente en recopiait cinq lignes sur sept, en annonçant les reprendre « sans modification » — une table dupliquée est précisément le mécanisme par lequel les contradictions de ce document se sont installées : les deux lignes non recopiées (le redémarrage du processus, et le sort de l'état `Création en attente`) manquaient sans que rien ne le signale, et une modification de l'une des deux copies n'a aucun moyen d'atteindre l'autre. Un implémenteur de J2b lit la table de `docs/j2a-spec.md` §3.2, jamais une copie.

Ce que J2b ajoute au routage, et qui lui appartient réellement :

- **Le scellement tient largement dans le budget de deux secondes de la suspension** : une opération RSA publique sur 32 octets se mesure en microsecondes. Le budget lui-même reste une hypothèse à sonder (§14.8).
- **Les états cibles `Verrouillé-session` que J2a ne pouvait qu'annoncer deviennent réels** : c'est tout l'objet du §4.1 ci-dessus.
- **La fermeture de session mène au verrouillage complet** non pour une raison de sécurité différente, mais parce que le processus se termine — il n'y a plus de mémoire où faire survivre un blob. C'est la seule ligne du routage dont la justification est propre à J2b, et c'est pourquoi elle est répétée ici.
- **`always_full_lock`** (`docs/j2a-spec.md` §2.6) force le verrouillage complet partout, et rend donc le mécanisme du §4.1 inopérant par choix de l'utilisateur — jamais par défaut.

**Ce que cet état achète réellement.** Un malware qui vide la mémoire de l'agent n'obtient qu'un texte chiffré que seule la présence physique de l'utilisateur peut desceller. C'est la seule défense réellement forte contre un vidage mémoire complet, y compris celui que la veille prolongée écrit sur disque — et c'est ce qui satisfait l'exigence du document liant §7.3 sans exiger un verrouillage complet à chaque fermeture de capot.

**Repli si le scellement échoue ou dépasse le budget** — machine non enrôlée, échec transitoire, TPM occupé : jamais d'attente, jamais de nouvelle tentative sur le chemin critique de la suspension. Transition directe vers Verrouillé complet, effacement seul. Dégradation sûre, jamais un blocage de la mise en veille.

---

## 5. La fenêtre de déverrouillage native

### 5.1 Nature

Win32 pur, sans aucune dépendance à un moteur de rendu web, avec un contrôle d'édition natif en style mot de passe. Si la saisie transitait par le moteur web de l'interface graphique, une faille de ce moteur exposerait le mot de passe maître et l'intérêt de toute l'architecture disparaîtrait.

### 5.2 Apparition

Jamais au démarrage de l'agent, qui démarre verrouillé et silencieux. Quatre déclencheurs, dont les deux derniers arrivent par le pipe :

1. le menu de l'icône de barre système ;
2. un raccourci clavier global optionnel ;
3. **`RequestUnlockWindow`** (`docs/j2a-spec.md` §5.2), envoyé explicitement par un client alors que le coffre est verrouillé. C'est la seule voie de déverrouillage d'un client de classe `Renderer` ou `Browser` : `sidvault-ui` linke un moteur de rendu web et ne peut donc jamais porter le mot de passe maître (`docs/design.md` §7.1), et le proxy encore moins. Le message ne porte aucun secret dans aucun sens ; il ne fait que demander.
4. une demande d'autofill ou de révélation arrivant d'un client de classe `Browser` alors que le coffre est verrouillé, que l'agent traite exactement comme le cas 3 sans exiger que le proxy ait envoyé le message.

**Dans les quatre cas, c'est l'agent seul qui décide d'afficher.** Un client ne fait jamais apparaître de fenêtre : il n'a aucune capacité d'affichage sur la surface native, et l'agent reste libre d'ignorer une demande — par exemple si une fenêtre est déjà ouverte, auquel cas il la ramène au premier plan (ci-dessous) plutôt que d'en créer une seconde. Le cas 3 se distingue du cas 4 par la seule chose qui compte pour l'audit : le premier est un geste que l'utilisateur vient de faire dans une fenêtre de SidVault, le second est déclenché par une page web, et le second reste soumis aux règles d'origine de J4 avant que quoi que ce soit ne soit servi.

**Le cas 4 est le seul des quatre à ne porter aucun geste utilisateur, et c'est précisément le cas le moins fiable pour autant.** Les cas 1 et 2 sont des actions volontaires sur une surface de l'agent ; le cas 3 est un clic que l'utilisateur vient de faire dans `sidvault-ui`. Le cas 4, lui, part d'une page web ordinaire, avant même toute règle d'origine de J4 : rien n'empêche une page malveillante de le déclencher en boucle pour fatiguer l'utilisateur à force d'invites, ou pour faire apparaître la fenêtre de saisie du mot de passe maître au moment précis où il s'apprête à taper autre chose — une surface de fatigue et d'usurpation d'invite exactement là où se tape le secret le plus sensible du produit. **L'agent limite donc les apparitions automatiques déclenchées par le cas 4, indépendamment de la page ou de l'onglet d'origine, à une par intervalle d'au moins cinq secondes** : toute demande reçue avant l'expiration de ce délai est silencieusement ignorée plutôt que mise en file ou différée. Ce plafond n'est pas une défense anti-phishing — les règles d'origine de J4 en restent une, sur un autre plan — mais une défense minimale contre la fatigue et l'usurpation d'invite au niveau de la fenêtre native elle-même, posée ici parce qu'elle ne dépend d'aucune règle d'origine encore inexistante en J2b.

**Jamais deux fenêtres.** L'agent tient un état « une fenêtre de déverrouillage est ouverte ». Toute nouvelle demande d'apparition ramène la fenêtre existante au premier plan plutôt que d'en créer une seconde : deux fenêtres liraient potentiellement deux tampons de mot de passe différents pour la même opération, une duplication d'état sensible sans bénéfice, l'utilisateur ne pouvant de toute façon taper que dans une fenêtre à la fois. La fenêtre est amenée au premier plan une fois à son ouverture, mais **n'est pas maintenue au-dessus de tout en permanence** : un retour agressif au premier plan à chaque requête gênerait un utilisateur qui a délibérément posé la fenêtre de côté pour aller chercher son fichier-clé.

### 5.3 Contenu

Un formulaire unique et minimal : champ mot de passe maître, zone d'erreur, boutons. Sur machine enrôlée, la fenêtre tente Hello automatiquement à l'ouverture — moindre friction, conforme à l'ergonomie visée — **tout en affichant d'emblée un bouton de repli « Utiliser le fichier-clé »**, sans attendre l'échec de Hello, pour ne jamais bloquer un utilisateur pressé derrière une invite biométrique lente. Sur machine non enrôlée, le sélecteur de fichier-clé est visible immédiatement.

**Qui lit le fichier-clé désigné dans cette fenêtre, et pourquoi c'est conforme.** C'est **l'agent lui-même**, dans son propre processus, sur le chemin que l'utilisateur vient de choisir dans le sélecteur de fichiers de cette fenêtre. Ce chemin ne traverse aucun message du protocole, n'est jamais conservé, et ne provient d'aucun client. `docs/j2a-spec.md` §1 énonce la règle exacte : *aucun message du protocole ne porte de chemin de fichier*, et *aucun client ne fait d'entrée-sortie sur le fichier-clé pour le compte de l'agent* — deux propriétés que cette lecture respecte intégralement, puisqu'il n'y a ici ni message ni client, seulement un geste direct de l'utilisateur sur une surface de l'agent.

**Sans cette lecture, les classes `Renderer` et `Browser` n'auraient aucune voie de déverrouillage sur machine non enrôlée.** `RequestUnlockWindow` est leur **seule** voie (`docs/j2a-spec.md` §5.2), et il ne fait qu'ouvrir cette fenêtre ; sur une machine non enrôlée, il n'existe pas de Windows Hello à tenter, et le keyslot 0 exige le fichier-clé. Un agent à qui l'on interdirait de lire un fichier-clé ne pourrait donc jamais déverrouiller pour `sidvault-ui` ni pour le proxy tant que la machine n'est pas enrôlée. Une rédaction antérieure de `docs/j2a-spec.md` §1 posait précisément cet interdit ; elle a été corrigée, et c'est la présente section qu'elle contredisait.

**Un seul chemin de déverrouillage actif à la fois.** Si Hello est en cours et que l'utilisateur bascule vers le fichier-clé, l'opération NCrypt en cours doit être annulée proprement — jamais une course entre les deux chemins, qui produirait deux tentatives concurrentes contre le même compteur d'échecs. Le mécanisme précis (annulation au retour de l'opération, ou verrou applicatif) se tranche au plan ; le principe est fixé ici.

### 5.4 Lecture et effacement du mot de passe

Le mot de passe est lu dans un tampon préalloué, effaçable dès sa réception. **Point souvent oublié : lire le texte d'un contrôle d'édition en copie une valeur qui reste par ailleurs dans le tampon interne du contrôle** — le vider côté application ne vide pas la copie que Windows conserve. Séquence retenue à la fermeture, succès ou annulation :

1. sélectionner tout puis effacer le contenu du contrôle ;
2. **vider explicitement son tampon d'annulation** — étape fréquemment omise : le contrôle conserve une copie du texte précédent accessible par annulation même après un effacement affiché ;
3. détruire le contrôle plutôt que le laisser survivre caché, pour ne pas prolonger la durée de vie d'un objet ayant détenu le secret.

**Limite assumée**, dans le même esprit que le document liant §4.7 : rien ne garantit que le gestionnaire de texte interne de Windows n'ait pas laissé une copie résiduelle en mémoire non gérée par l'application. C'est une limite du contrôle natif, documentée comme meilleur effort, jamais présentée comme une garantie.

---

## 6. L'icône de barre système

**Choix technique : `Shell_NotifyIconW` en direct, zéro dépendance de fenêtrage supplémentaire.** Une couche d'abstraction multiplateforme serait relativement lourde en dépendances transitives pour un agent dont l'empreinte cible est de 5 à 10 Mo et qui n'a besoin que de Windows — et le document liant tient le nombre de dépendances au minimum.

**Menu**, dans l'ordre : *Ouvrir SidVault* — si verrouillé, ouvre d'abord la fenêtre de déverrouillage, puis l'interface une fois le déverrouillage réussi ; *Verrouiller maintenant* — actif seulement à l'état déverrouillé, envoie le déclencheur manuel à la machine à états ; *Enrôler cette machine* / *Désenrôler cette machine* selon l'état — actif seulement à l'état déverrouillé, ouvre la fenêtre native pour la saisie du mot de passe maître et exécute le flux du §3.3 ou du §3.6, cette entrée étant la seule surface graphique d'où l'enrôlement puisse être déclenché ; séparateur ; *À propos*, texte statique ; *Quitter l'agent*, avec confirmation explicite (« l'autofill et le déverrouillage cesseront de fonctionner jusqu'au prochain démarrage de session »), pour éviter une fermeture accidentelle qui surprendrait l'utilisateur au moment où il tente ensuite un autofill silencieux.

**Une icône par état de la machine, soit cinq — et non trois.** La machine à états compte cinq états depuis `docs/j2a-spec.md` §3.1 ; une rédaction précédente de cette section n'en couvrait que trois, laissant `Aucun coffre` et `Création en attente` sans représentation visuelle alors que ce sont précisément les deux états où l'utilisateur a le plus besoin de savoir où il en est.

| État (`docs/j2a-spec.md` §3.1) | Icône | Info-bulle | Menu |
|---|---|---|---|
| **Aucun coffre** | distincte : cadenas ouvert barré, ou équivalent signalant l'absence d'objet | « SidVault — aucun coffre sur ce profil » | *Ouvrir SidVault*, *Verrouiller maintenant* et les entrées d'enrôlement sont **inactives** ; *À propos* et *Quitter l'agent* restent actifs |
| **Création en attente** | distincte, transitoire | « SidVault — création en cours, confirmation requise » | toutes les entrées inactives **sauf** *Quitter l'agent* : la fenêtre du kit (§8.2) a le geste de l'utilisateur, et lui offrir une seconde surface d'action pendant cette fenêtre reviendrait à multiplier les façons de détruire une clé de récupération qui n'existe qu'une fois |
| **Verrouillé** | cadenas fermé | « SidVault — verrouillé » | *Ouvrir SidVault* ouvre d'abord la fenêtre de déverrouillage |
| **Verrouillé-session** | distincte des deux précédentes | « SidVault — verrouillé, Windows Hello suffit » | idem |
| **Déverrouillé** | cadenas ouvert | « SidVault — déverrouillé » | toutes les entrées actives |

**Pourquoi `Verrouillé-session` mérite sa propre icône**, argument inchangé : sans elle, un utilisateur voyant le même cadenas dans les deux cas ne comprend pas pourquoi tantôt on lui redemande le mot de passe maître, tantôt seulement son doigt sur le capteur — une incohérence perçue qui use la confiance dans l'outil.

**Pourquoi `Aucun coffre` en mérite une aussi, et ce qu'elle ne peut pas encore proposer.** Sans elle, un premier lancement est indistinguable d'un coffre verrouillé : l'utilisateur clique *Ouvrir SidVault*, obtient une fenêtre de déverrouillage, et tente d'ouvrir un coffre qui n'existe pas. Il faut le dire honnêtement : en J2b, **aucune entrée de menu ne crée de coffre**, parce qu'aucun point d'entrée de création natif n'est spécifié (§8.4). L'info-bulle et le menu de cet état ne proposent donc rien à cet endroit ; combler ce manque est une exigence reportée avec son jalon propriétaire (`docs/design.md` §13). Signaler l'état sans offrir l'action est préférable à ne rien signaler du tout, et c'est ce que fait cette ligne.

**Le démarrage automatique désactivé (§10) n'est pas un sixième état** : c'est une **surcharge** — pastille ou incrustation — appliquée par-dessus l'icône de l'état courant, quel qu'il soit, et signalée en plus dans l'info-bulle. Le traiter comme un état à part entière obligerait à définir son croisement avec les cinq autres, soit dix icônes ; il est orthogonal, il se représente orthogonalement.

**Ce que l'icône n'expose jamais.** Aucune liste d'entrées, aucun titre de site, aucun mot de passe, aucun code TOTP, **pas même en info-bulle**. Le document liant §7.1 juge chaque surface au critère de capacité, pas à son appartenance à une liste ; une surface d'information supplémentaire, même passive, ne serait auditée par aucune des règles qui encadrent les trois surfaces natives de ce jalon. L'info-bulle se limite au nom de l'application et à l'état.

---

## 7. Notifications de session et d'alimentation

### 7.1 Deux canaux, délibérément différents

**Session** — verrouillage de la station et fermeture de session : abonnement sur la fenêtre cachée top-level (jamais une fenêtre de type « messages seuls », dont le support pour cet usage n'est pas confirmé — §14.3), livraison par la pompe de messages.

**Alimentation** — suspension : `RegisterSuspendResumeNotification` en **mode callback**, qui ne dépend d'aucune fenêtre ni d'aucune pompe de messages. Ce n'est pas seulement une possibilité, c'est un choix délibéré, pour la raison du §7.2.

### 7.2 Ce qui arrive si le gestionnaire est bloqué

La réponse diffère selon le canal, et c'est le point le plus structurant de cette section.

- Les notifications de session ne sont livrées que par la pompe de messages. Si le thread qui l'exécute est bloqué — attente d'une écriture disque, verrou tenu par une opération en cours — la notification n'est pas traitée tant qu'il ne se débloque pas. **Contrainte de conception directe : le thread propriétaire de la fenêtre cachée n'exécute jamais rien d'autre qu'une pompe de messages et un aiguillage trivial.** Toute réaction est déléguée par un canal au reste de l'agent, jamais exécutée en ligne dans le traitement du message. C'est une règle de threading pour tout l'agent, pas seulement pour cette notification.
- La notification de suspension est livrée sur un thread système indépendant : un blocage du thread de fenêtre n'empêche pas sa livraison. Le risque se déplace sans disparaître — si le callback exécute lui-même du travail bloquant, le budget de deux secondes est menacé. Le callback doit donc, lui aussi, se limiter à pousser l'événement dans le canal et revenir immédiatement : aucune entrée-sortie, aucun verrou potentiellement tenu ailleurs.

**Conséquence combinée :** le budget de deux secondes ne dépend structurellement ni de la pompe de messages, ni d'un thread partagé avec une opération d'entrée-sortie. C'est un choix d'architecture de threading, pas seulement un choix d'API, et c'est lui qui rend la garantie de J2a atteignable plutôt qu'espérée.

---

## 8. Le kit de récupération

### 8.1 Où il est rendu, et pourquoi

**Le kit de récupération est rendu et imprimé par la surface native de l'agent, jamais par le processus d'interface graphique.**

Le raisonnement qui interdit la saisie du mot de passe maître dans un moteur de rendu web s'applique mot pour mot ici, et plus fortement : la clé de récupération ouvre le coffre **à elle seule**, sans mot de passe maître ni fichier-clé, ce qui la rend *plus* sensible que le mot de passe maître, lequel n'ouvre rien sans son second facteur. C'est exactement pourquoi la règle de classification du document liant §5.2 point 3 range `sidvault-ui` en classe `Renderer` et lui interdit de recevoir la clé de récupération et les octets du fichier-clé, et pourquoi `CreateVault` — le seul message qui les renvoie — est réservé à la classe `Terminal` (`docs/j2a-spec.md` §5.2). Faire transiter le kit par le moteur web de l'interface pour bénéficier d'un rendu HTML et d'un QR code commodes reviendrait à percer exactement la frontière que l'architecture à trois processus existe pour tenir.

Une variante intermédiaire — produire un PDF sur disque et le confier au spouleur d'impression — a été examinée et **écartée comme pire qu'une fenêtre** : elle ajoute un fichier en clair persistant sur le disque au risque de spouleur qui existe de toute façon, sans supprimer ce dernier.

Le coût est assumé : le rendu du QR code du fichier-clé et la mise en page imprimable se font en Win32/GDI plutôt qu'en HTML, ce qui est nettement plus coûteux à écrire.

### 8.2 Contenu et séquence

Le kit porte la clé de récupération de 256 bits en Base32 groupée, transcriptible à la main, et une copie du fichier-clé en QR code — sa taille fixe et connue rend cette reproduction intégrale possible. Il est destiné à un rangement physique hors ligne.

**D'où viennent les octets du fichier-clé rendus en QR code : de la mémoire, jamais du disque.** Le kit s'affiche immédiatement après `CreateVault` (§8.2 ci-dessous), c'est-à-dire à l'instant où l'agent vient lui-même de tirer ces 256 bits du CSPRNG et les tient encore dans l'état `Création en attente` (`docs/j2a-spec.md` §3.1). Il n'y a donc ici **aucune lecture de fichier du tout** : ni par l'agent, ni par un client, ni par un chemin traversant le protocole. C'est le cas le plus simple de la règle de `docs/j2a-spec.md` §1, et il est écrit ici parce qu'une lecture rapide de « l'agent rend le fichier-clé en QR code » pourrait faire croire le contraire.

La fenêtre native du kit apparaît immédiatement après la création du coffre, dans la même fenêtre que la saisie. Le bouton de fin reste inactif tant que l'utilisateur n'a pas confirmé explicitement avoir imprimé et rangé le kit — c'est ce que le protocole de J2a matérialise par la confirmation obligatoire précédant la première écriture. Tant que cette confirmation n'a pas eu lieu, rien n'est écrit sur disque.

**Aucune réimpression n'est possible, et ce n'est pas un refus de prudence.** La clé de récupération n'est jamais conservée sous forme réversible : `sidvault-core` ne la garde que dérivée dans le keyslot, et son renouvellement est différé. Cette fenêtre est le seul et unique instant de la vie d'un coffre où la clé existe sous forme lisible. Le texte affiché doit le dire sans détour.

### 8.3 Le risque du spouleur, documenté plutôt que prétendu résolu

Imprimer, quel que soit le processus qui déclenche l'impression, passe par le spouleur d'impression Windows, qui écrit par défaut un fichier de travail contenant la page rendue — donc la clé de récupération en clair — le temps de l'impression, et potentiellement plus longtemps si l'imprimante est lente, en erreur, ou si la conservation des documents imprimés est activée sur la file d'attente. **Ce fichier est hors du contrôle de l'application** : aucun processus de SidVault ne choisit le comportement du spouleur.

C'est un risque réel et structurel, documenté ici avec la même honnêteté que le document liant documente les limites du compteur de génération. Une atténuation partielle existe — désactiver la conservation du document sur la file — mais elle réduit la fenêtre d'exposition sans l'éliminer, le spouleur restant un composant du système et non de l'application. L'API exacte reste à identifier (§14.7).

### 8.4 Fermeture du chemin de création par CLI — critère de fin

`docs/j2a-spec.md` §6.5 autorise `sidvault init` à créer un coffre en J2a, faute de surface native, avec la clé de récupération affichée une seule fois dans un terminal — jamais le kit imprimé de la présente section. Ce chemin a été accepté comme un compromis temporaire, pas comme une seconde méthode de création permanente : une fois le kit natif décrit en §8.1–8.2 disponible, il devient le seul endroit du projet où une clé de récupération peut encore fuiter par une surface que l'application ne maîtrise pas — défilement de terminal, fichier d'historique, tampon de multiplexeur, enregistrement d'écran (`docs/j2a-spec.md` §6.5).

**Le critère de fin de J2b inclut donc, sans exception, le verrouillage explicite de la création de coffre par le CLI derrière un indicateur de développement.** Concrètement, et il n'y a plus qu'une seule voie : la commande `sidvault init` exige un indicateur explicite (par exemple `--dev-only`) qui documente sans ambiguïté qu'aucun kit ne sera jamais généré pour le coffre ainsi créé. Sans cet indicateur, la commande refuse et renvoie l'utilisateur vers la surface native. Un compromis livré sans condition de retrait devient permanent — c'est précisément ce que cette exigence empêche.

**Pourquoi la seconde option, écartée, ne peut pas être retenue.** Une rédaction précédente offrait un choix : soit l'indicateur ci-dessus, soit l'arrêt pur et simple de l'acceptation de `CreateVault`/`ConfirmVaultCreation` depuis un client `Terminal` — « auquel cas ils ne sont plus acceptés de personne, aucune autre classe n'y ayant jamais eu droit ». Cette phrase disait exactement ce qui rend l'option impraticable, sans en tirer la conséquence : **elle laisse J2b incapable de créer un coffre par quelque voie que ce soit.** Elle suppose un point d'entrée de création natif que ce document ne spécifie nulle part — aucune entrée de menu de l'icône (§6), aucun déclencheur de fenêtre (§5.2), et le §8.2 se contente de dire que la fenêtre du kit apparaît *après* la création sans jamais dire ce qui démarre celle-ci. Un critère de fin qui rend le produit inutilisable sur une machine vierge n'est pas un critère de fin ; l'option est donc supprimée, et non laissée « au choix de l'implémentation ».

**Ce que cela laisse ouvert, et qui appartient à un autre jalon.** Il manque toujours un chemin de création de coffre non réservé au développement. Ce n'est pas une question ouverte mais une exigence décidée, consignée avec son jalon propriétaire dans les exigences reportées de `docs/design.md` §13. Deux contraintes y sont déjà fixées et n'ont pas à être rediscutées : ce point d'entrée est une **surface native de l'agent**, jamais `sidvault-ui`, puisque `CreateVault` renvoie la clé de récupération et les octets du fichier-clé et reste donc réservé à la classe `Terminal` (`docs/j2a-spec.md` §4.3, §5.2) ; et il doit exister **avant tout jalon de mise à disposition**, un utilisateur qui installe SidVault sur une machine vierge n'ayant aucune raison d'invoquer un indicateur de développement pour créer son premier coffre.

---

## 9. Hygiène du presse-papiers

**Dépôt.** Les deux formats de contrôle qui excluent le contenu de l'historique du presse-papiers et de sa synchronisation cloud sont enregistrés **une fois au démarrage** plutôt qu'à chaque copie. Le presse-papiers est ouvert avec la fenêtre cachée de l'agent comme propriétaire, jamais sans propriétaire : un propriétaire identifiable simplifie le diagnostic si une autre application le retient plus longtemps que prévu. Sans ces formats, l'historique du presse-papiers de Windows archiverait les mots de passe en clair.

**Si l'ouverture du presse-papiers échoue** — situation transitoire courante, de nombreux gestionnaires tiers l'ouvrent brièvement à chaque changement : jusqu'à cinq tentatives avec un délai croissant court, puis un échec signalé à l'utilisateur (« Impossible de copier — le presse-papiers est occupé »), plutôt qu'une attente indéfinie ou un blocage silencieux.

**Effacement différé.** Au terme du délai configuré, ou immédiatement si un déclencheur de verrouillage survient avant, le numéro de séquence du presse-papiers est comparé à celui capturé au dépôt. Inchangé : le contenu de SidVault est toujours là, il est effacé. **Changé : une autre application a pris la main, et l'agent ne fait rien** — écraser à ce stade effacerait le contenu de l'autre application, pas le secret de SidVault qui n'y est de toute façon plus, et punirait un usage normal de l'ordinateur pour un problème qui n'existe plus.

**Fenêtre résiduelle assumée :** entre la lecture du numéro de séquence et l'effacement, une autre application pourrait déposer son contenu — course pratiquement inexploitable et sans conséquence de sécurité, documentée pour ne pas la redécouvrir plus tard comme un mystère.

C'est ce sous-système qui rend opérant le message de copie du protocole de J2a, lequel répond `NotYetSupported` jusqu'à ce jalon. **C'est l'agent qui écrit dans le presse-papiers, jamais un client** : un secret de moins traverse un processus, et il n'y a qu'un seul endroit à faire juste plutôt que trois.

---

## 10. Démarrage automatique

**La tâche planifiée est créée par l'installeur, pas par l'agent.** J2b ne construit aucun code de création de tâche : seulement une vérification en lecture au démarrage. Dupliquer la logique de création dans l'agent résident *et* dans l'installeur ajouterait du code et des dépendances transitives à un processus dont l'empreinte cible est de 5 à 10 Mo, pour un besoin qui ne se présente qu'une fois par machine. Coût si ce choix est faux : tant que l'installeur (J5) n'existe pas, il faudra créer la tâche à la main pour valider le comportement de démarrage — un désagrément de test, pas un défaut de conception.

**L'agent vérifie que la tâche existe *et est activée*.** Cette seconde vérification n'est pas cosmétique : le gestionnaire des tâches de Windows 11 permet de désactiver une tâche de démarrage sans la supprimer, chemin courant et facilement découvert par un utilisateur qui « nettoie » ses applications au démarrage sans comprendre qu'il coupe aussi son gestionnaire de mots de passe.

**Si elle est absente ou désactivée**, l'agent ne la recrée jamais lui-même : signal visible mais non intrusif — la **surcharge** de l'icône décrite au §6, appliquée par-dessus l'icône de l'état courant et jamais à sa place, plus une mention explicite dans l'info-bulle — et une entrée de menu qui ouvre directement le panneau Windows concerné plutôt que de tenter une réparation silencieuse. C'est le principe du document liant, jamais de dégradation silencieuse, étendu par analogie.

---

## 11. Vérification d'identité du binaire client

Le mécanisme complet est spécifié en J2a (`docs/j2a-spec.md` §4.2) : il n'exige aucune session interactive et appartient donc à ce jalon-là. Deux points le concernent néanmoins ici, parce qu'ils touchent au verdict d'ensemble.

**Face à l'attaquant réellement visé, le mécanisme tient — une fois installé.** `%ProgramFiles%` n'est pas inscriptible sans élévation : un attaquant de niveau utilisateur ne peut ni y déposer un faux binaire, ni modifier le manifeste d'empreintes qui s'y trouve — celui-ci est écrit par l'installeur, qui tourne élevé une seule fois, et bénéficie donc de la même protection que les binaires qu'il décrit, sans mécanisme supplémentaire.

**J2b n'a pas non plus d'installeur, et hérite donc du mode développement de J2a.** L'installeur est J5 : jusque-là, y compris pendant toute la validation manuelle de ce jalon (§13), l'agent tourne contre le manifeste reconstruit au démarrage décrit en `docs/j2a-spec.md` §4.2.1, dont la garantie contre un attaquant capable d'écrire à côté de l'agent est **nulle**. Conséquence à ne pas laisser implicite : aucune conclusion de la validation manuelle de J2b ne doit être présentée comme une preuve que la vérification d'identité des clients protège quoi que ce soit — elle prouve seulement que le mécanisme fonctionne, pas que sa fondation existe. Un coffre réel ne doit pas être ouvert par un agent en mode développement.

**La canonisation de chemin n'est pas optionnelle.** Comparer par simple préfixe le chemin d'exécutable renvoyé par Windows serait défait par une jonction NTFS pointant hors de `%ProgramFiles%` vers un emplacement inscriptible. La canonisation par `GetFinalPathNameByHandleW` est adoptée comme décision de projet, et sa vérification empirique figure en §14.6 avec son repli.

**Verdict : le mécanisme vaut ce qu'il coûte.** Gratuit à l'exécution, sans expiration, sans certificat, sans dépendance réseau — cohérent avec l'engagement de zéro appel réseau et avec la contrainte de coût zéro. Ce n'est pas un substitut à une signature Authenticode dans l'absolu : un attaquant avec élévation, ou capable d'altérer l'installeur avant qu'il écrive le manifeste, n'est pas couvert. Le document liant ne prétend pas les couvrir.

---

## 12. Ce que J2b exclut explicitement

- **Le protocole, le serveur de pipe, le cycle de vie du fichier et la machine à états** : livrés par J2a et non réécrits.
- **L'interface graphique complète** (liste, recherche, édition, générateur, consultation des machines enrôlées) : J3. J2b ne fournit que les trois surfaces natives de l'agent. Le **déclenchement** de l'enrôlement et du désenrôlement reste en J2b, sur la surface native (§3.3, §3.6) : J3 en affiche l'état et y renvoie, sans jamais porter le mot de passe maître.
- **La création de la tâche planifiée et l'installeur** : J5.
- **Les règles d'origine anti-phishing et le proxy** : J4.
- **Le durcissement anti-débogage, l'anti-injection de DLL, le jeton restreint** : reportés par le document liant §2, sans réécriture nécessaire pour les accueillir.
- **Le renouvellement de la clé de récupération**, et donc toute réimpression du kit : impossible avec le format actuel (§8.2).
- **La suppression du risque de spouleur d'impression** (§8.3) : atténué, jamais éliminé.

---

## 13. Stratégie de test

J2b est, par définition, le jalon dont l'essentiel n'est pas automatisable. Le dire franchement vaut mieux que de gonfler une suite de tests qui ne prouverait rien.

**Ce qui reste automatisable sans bureau interactif :** la logique de routage des déclencheurs vers les états cibles (déjà couverte par J2a, à ne pas redupliquer) ; le repli quand le scellement échoue, en simulant un échec du fournisseur ; la logique de séquence du presse-papiers, en fournissant à la main les numéros de séquence, sans abstraire l'appel Win32 lui-même ; la canonisation de chemin (§14.6), qui se teste par la création d'une jonction factice ; le rendu du kit de récupération produit sous forme d'image, comparé à une référence, sans passer par une imprimante.

**Ce qui exige une session interactive réelle et un humain**, et doit donc faire l'objet d'une procédure de validation manuelle écrite, exécutée avant la clôture du jalon : l'enrôlement complet avec geste Hello, et le désenrôlement ; le descellement au déverrouillage, y compris l'annulation par l'utilisateur ; le verrouillage et le déverrouillage réels de la station ; une vraie mise en veille et une vraie reprise ; l'impression réelle du kit sur une imprimante ; le comportement du presse-papiers dans une session complète, avec l'historique activé et un gestionnaire tiers installé ; la désactivation de la tâche de démarrage depuis le gestionnaire des tâches.

**Ce que J2b mesure désormais, et qui ne figure plus ici comme hors de portée : le budget de suspension.** Une rédaction précédente de ce paragraphe rangeait le chiffre réel du budget parmi les choses qu'« aucune mesure ne peut établir sans un harnais mesurant le temps réel jusqu'à la reprise » — alors que la §14.8, ajoutée depuis, prescrit exactement ce harnais, et que le §15 fait d'un verdict de chaque sonde du §14 un critère de fin. Les deux sections se contredisaient : celle-ci n'avait pas été mise à jour. La mesure appartient donc à la validation manuelle du paragraphe précédent, avec la même nature que les autres — un constat humain consigné, jamais une preuve d'intégration continue.

**Ce qui reste réellement hors de portée même en J2b :** une *garantie* sur le budget de suspension, par opposition à sa mesure — la §14.8 établit ce qu'une machine du projet observe sur les éditions de Windows 11 effectivement essayées, jamais que la valeur vaille pour toute machine, toute édition et tout état de charge, ce qu'aucun harnais ne peut établir ; une vraie coupure d'alimentation, limite de plateforme déjà consignée par J2a ; le parcours utilisateur complet d'une mise à jour, qui appartient à J5.

---

## 14. Ce qui doit être sondé avant l'implémentation

Chaque point porte une hypothèse, la manière de la vérifier, et le repli si le résultat est défavorable. **Aucun n'a été vérifié empiriquement à ce jour.** Les six premiers sont hérités de la conception de J2b ; le septième est ajouté par la décision d'assigner l'impression du kit à ce jalon (§8) ; les cinq suivants (§14.8 à §14.12) sont ajoutés lors de la clôture des défauts importants de J2, pour la même raison qui a produit les douze premiers : une hypothèse structurante circulait dans le texte sans figurer sur cette liste, ce qui rend la règle du §2 — aucune ligne de code de production contre une hypothèse non sondée — décorative tant que la liste n'est pas complète.

**14.1 — La politique d'interface utilisateur d'une clé du fournisseur de plateforme garde-t-elle uniquement les opérations sur la partie privée, ou aussi celles sur la partie publique ?**
*C'est l'hypothèse la plus lourde de conséquences de tout ce document.* Le mécanisme de Verrouillé-session (§4.1) suppose que sceller la clé de coffre par chiffrement public **ne déclenche pas** Hello, faute de quoi chaque verrouillage de station imposerait une invite biométrique. **Vérification :** une sonde interactive minimale — création de clé persistée, chiffrement, déchiffrement — lancée par un humain depuis une session Windows normale, observant si l'invite apparaît au seul chiffrement. **Repli :** abandonner le scellement opportuniste ; Verrouillé-session redevient strictement identique à Verrouillé pour tous les déclencheurs automatiques, exactement le comportement déjà prévu par J2a en l'absence de TPM. **Ce n'est pas la dégradation neutre que la rédaction précédente de ce repli affirmait.** Dire qu'elle ne coûte « aucune sécurité ni fonctionnalité au-delà du confort visé » passait sous silence ce que `docs/design.md` §7.2 dit ailleurs en toutes lettres : exiger le mot de passe maître complet à chaque fermeture de capot « pousse l'utilisateur vers un mot de passe maître court : c'est une régression de sécurité réelle, atteinte par l'ergonomie ». C'est très exactement le renversement que ce repli réintroduirait. **Si cette sonde échoue**, `docs/design.md` (§2 sous P2, §4.5, §7.2) doit être amendé pour retirer l'affirmation que Verrouillé-session résout ce compromis, et le projet doit reconnaître qu'il n'a alors plus de réponse au conflit ergonomie/sécurité de la veille prolongée au-delà d'accepter explicitement l'un des deux risques — un mot de passe maître affaibli par la friction, ou une exposition mémoire prolongée pendant la veille.

**14.2 — La création de clé persistée sur le fournisseur de plateforme fonctionne-t-elle sans identité de paquet depuis un exécutable Win32 classique ?**
L'hypothèse « CNG pur n'a pas cette contrainte, contrairement à l'API WinRT » est répétée dans les documents de recherche du projet sans avoir jamais été testée. **Vérification :** un premier appel de fumée depuis le binaire de développement non empaqueté, **avant** d'écrire quoi que ce soit autour de cette hypothèse. **Repli :** paquet creux, la solution de secours déjà identifiée pour l'API WinRT — coût de repli identique, seul le déclencheur diffère.

**14.3 — L'abonnement aux notifications de session fonctionne-t-il avec une fenêtre top-level jamais rendue visible ?**
Le choix d'une fenêtre top-level cachée plutôt que d'une fenêtre « messages seuls » réduit déjà ce risque, mais le choix lui-même reste à confirmer. **Vérification :** verrouiller et déverrouiller une session réelle pendant que l'agent de développement tourne, observer la réception. **Repli :** rendre la fenêtre effectivement visible mais réduite à un pixel hors écran — technique de repli connue — au prix d'une ligne supplémentaire dans le gestionnaire de fenêtres.

**14.4 — La notification de suspension est-elle livrée, avec le même budget de deux secondes, avant une hibernation automatique déclenchée par batterie faible plutôt que par une action de l'utilisateur ?**
Directement pertinent, puisque le scellement de Verrouillé-session dépend de la réception effective de cet événement dans ce budget. **Vérification :** test sur un portable réel, seuil de batterie critique configuré haut pour déclencher l'hibernation rapidement en conditions contrôlées. **Repli :** traiter ce chemin comme non couvert et le documenter publiquement — l'hibernation par batterie faible resterait un scénario où le coffre pourrait être en mémoire en clair au moment où la RAM est écrite sur disque, un défaut réel à signaler plutôt qu'à cacher ; un filet additionnel serait une surveillance périodique du niveau de charge, pour verrouiller préventivement sous un seuil, indépendamment de toute notification.

**14.5 — Le parentage de l'invite Hello fonctionne-t-il lorsque l'appel provient d'un thread autre que celui qui possède la fenêtre ?**
La règle de threading du §7.2 pousse l'opération sur un thread de travail. Un mauvais parentage ferait apparaître l'invite en arrière-plan, invisible — reproduisant sur une machine avec écran le blocage déjà rencontré par la sonde Hello, récupérable seulement si l'utilisateur remarque l'icône clignotante. **Vérification :** test interactif observant explicitement si l'invite apparaît au premier plan. **Repli :** forcer l'appel sensible sur le thread propriétaire de la fenêtre, au prix du blocage de sa pompe de messages pendant l'attente — acceptable, puisqu'il s'agit d'une attente d'action utilisateur explicite et non du chemin critique de deux secondes.

**14.6 — La canonisation de chemin neutralise-t-elle réellement une jonction NTFS sur un chemin `%ProgramFiles%\SidVault\...` ?**
Hypothèse nouvelle, non testée par la recherche préalable. **Vérification :** test créant une jonction factice vers un dossier utilisateur inscriptible et vérifiant que la comparaison canonisée la détecte. **Repli :** comparer en complément l'identifiant de volume et l'index de fichier NTFS du binaire connecté à ceux enregistrés dans le manifeste — plus lourd, mais insensible par nature à toute forme de lien, puisqu'il identifie le fichier physique et non son chemin d'accès.

**14.7 — Existe-t-il une API permettant de demander au spouleur de ne pas conserver le document imprimé, et quelle est l'exposition résiduelle ?**
Ajouté par l'assignation de l'impression du kit à ce jalon (§8.3). **Vérification :** lecture de la documentation des API d'impression et test d'une impression réelle, en inspectant le répertoire de travail du spouleur pendant et après. **Repli :** aucune atténuation, et le risque est documenté tel quel dans la documentation utilisateur — l'utilisateur qui imprime son kit doit savoir qu'un fichier de travail transitoire a existé sur sa machine, comme il sait déjà que le kit papier lui-même doit être rangé hors ligne.

**14.8 — Le budget de deux secondes entre la notification de suspension et la suspension effective (`docs/j2a-spec.md` §3.4) est-il réellement fixe, non configurable, et valable sur les éditions de Windows 11 ciblées ?**
Cette valeur est aujourd'hui affirmée comme un fait établi depuis Vista, sourcée uniquement par la documentation Microsoft de gestion de l'alimentation, jamais mesurée sur une machine du projet — exactement le schéma qu'une hypothèse non vérifiée a déjà emprunté une fois ici avant d'être écartée (`docs/design.md` §4.3). **Vérification :** sur une machine réelle, provoquer une mise en veille et chronométrer, à la main ou par un petit harnais horodatant l'appel de callback et la reprise, le délai effectivement observé, répété sur plusieurs éditions de Windows 11 dans la mesure du possible — une mesure manuelle, jamais une preuve d'intégration continue, dans le même esprit que `docs/j2a-spec.md` §8.2 refuse déjà une latence bruitée comme preuve. **Repli si le budget réel est inférieur à deux secondes :** exécuter la liste d'effets de `docs/j2a-spec.md` §3.4 dans un ordre de criticité décroissante plutôt que dans l'ordre actuel — **d'abord le couple indissociable « sceller la clé (§4.1), puis la détruire »**, ensuite l'annulation des requêtes en vol, et l'effacement du presse-papiers en dernier — pour que la part réellement sensible du travail ait le plus de chances de s'exécuter avant coupure.

**Ce que ce repli ne doit surtout pas faire, parce qu'une première rédaction le faisait.** Elle réordonnait la liste en « détruire la clé de coffre en premier », en laissant tomber l'étape de scellement que `docs/j2a-spec.md` §3.4 place *avant* la destruction. Or sceller après avoir détruit est impossible : la clé n'existe plus. Ce réordonnancement ne raccourcissait donc pas une séquence, il **supprimait `Verrouillé-session`** — chaque suspension automatique devenant un verrouillage complet, définitivement et pour toutes les machines, y compris celles où le budget réel n'a jamais posé de problème. Il présentait comme un simple gain de robustesse la réintroduction exacte de la régression que le §14.1 nomme : exiger le mot de passe maître complet à chaque fermeture de capot pousse l'utilisateur vers un mot de passe maître court. Le couple « sceller puis détruire » se déplace donc d'un bloc dans l'ordre, et ne se scinde jamais.

**Et si même ce couple ne tient pas dans le budget mesuré ?** Alors le repli n'est plus un réordonnancement mais une perte de fonctionnalité, et il faut le dire comme tel plutôt que de le maquiller : la suspension retombe sur le repli déjà prévu au §4.2 — transition directe vers Verrouillé complet, effacement seul — **avec exactement le coût que le §14.1 décrit pour son propre repli**, à savoir que le projet n'a plus de réponse au conflit ergonomie/sécurité de la veille prolongée sur ce déclencheur précis, et doit l'assumer publiquement. Les autres déclencheurs automatiques (inactivité, verrouillage de la station), qui ne sont soumis à aucun budget, conservent `Verrouillé-session` : la perte est bornée à la suspension, jamais généralisée à tout le mécanisme. C'est cette borne qui distingue ce cas du repli du §14.1, lequel supprime `Verrouillé-session` partout.

**Si le budget réel est supérieur :** aucune conséquence, la marge est simplement plus confortable qu'annoncé.

**14.9 — La suppression d'une clé persistée du fournisseur de plateforme exige-t-elle réellement un geste Windows Hello, ou seule une opération sur la partie privée le fait-elle ?**
Le désenrôlement (§3.6) suppose que supprimer la clé n'est pas une opération sur sa partie privée protégée, et procède donc sans invite. **Vérification :** créer une clé gated Hello, puis la supprimer, en observant si l'invite apparaît à la suppression elle-même. **Repli :** si la suppression exige Hello, le désenrôlement gagne une invite Hello avant la suppression de la clé — un coût d'ergonomie d'une ligne dans le flux du §3.6, jamais un problème de sécurité.

**14.10 — Le fournisseur de plateforme accepte-t-il réellement RSA-OAEP avec les paramètres attendus, et une charge utile de 32 octets tient-elle sous sa limite pratique ?**
Le §3.3 point 5 assume à la fois le support d'OAEP (par opposition à PKCS#1 v1.5 seul) et une limite pratique de l'ordre de 245 octets pour une clé de 2048 bits — largement au-dessus des 32 octets du secret de machine, mais jamais vérifié contre ce fournisseur précis. **Vérification :** chiffrer puis déchiffrer un tampon de 32 octets via `NCryptEncrypt`/`NCryptDecrypt` avec `NCRYPT_OAEP_PADDING_INFO`, sur une clé réelle du Platform Crypto Provider à la longueur retenue. **Repli :** si OAEP n'est pas accepté, substituer PKCS#1 v1.5 pour cette seule opération interne à taille fixe — un compromis acceptable ici précisément parce que le clair est un secret aléatoire de longueur fixe, jamais une donnée influencée par un attaquant ; si la limite pratique est plus étroite que prévu, augmenter la longueur de clé (3072 bits) à un coût négligeable, la finalisation n'étant payée qu'une fois par machine enrôlée.

**14.11 — Le drapeau d'écrasement de `NCryptCreatePersistedKey` remplace-t-il proprement une clé persistée existante du même nom ?**
Le §3.3 point 1 assume qu'un ré-enrôlement peut recréer la clé sans nettoyage manuel préalable. **Vérification :** créer une clé persistée sous un nom fixe, la recréer avec le drapeau d'écrasement, vérifier que l'ancienne a disparu et que la nouvelle seule répond aux opérations suivantes — un test de fumée, sans session interactive requise pour cette seule vérification. **Repli :** si l'écrasement ne remplace pas proprement, supprimer explicitement l'ancienne clé (`NCryptDeleteKey`) juste avant de créer la nouvelle, une fois le nouveau secret chiffré avec succès — un remplacement en deux temps plutôt qu'un en un seul, au prix d'une fenêtre brève sans clé pendant une opération déjà rare et délibérée.

**14.12 — Les formats d'exclusion du presse-papiers, enregistrés une fois au démarrage, restent-ils honorés à chaque copie ultérieure tout au long de la vie du processus ?**
Le §9 assume que l'enregistrement fait une fois au démarrage suffit pour toute copie suivante, y compris après qu'une autre application a repris la main sur le presse-papiers entre-temps. **Vérification :** dans une session réelle, copier plusieurs fois avec des actions d'une autre application intercalées, et vérifier à chaque fois, historique du presse-papiers activé, que le contenu de SidVault n'y apparaît jamais. **Repli :** si l'exclusion ne persiste pas, ré-enregistrer les formats à chaque copie plutôt qu'une fois au démarrage — un coût de latence négligeable par copie, pas une refonte.

---

## 15. Critère de fin

J2b est terminé quand :

- l'enrôlement complet (secret scellé, keyslot machine ajouté) et le désenrôlement ont été exécutés et consignés par la procédure de validation manuelle du §13 ;
- le descellement au déverrouillage sur machine enrôlée, y compris l'annulation par l'utilisateur pendant l'invite Hello, a été validé par la même procédure ;
- le verrouillage et le déverrouillage réels de la station, une vraie mise en veille et une vraie reprise ont été observés produire les transitions attendues par `docs/j2a-spec.md` §3.2 ;
- la fenêtre de déverrouillage native (§5), l'icône de barre système avec ses **cinq** états visuels — un par état de `docs/j2a-spec.md` §3.1 — et sa surcharge de démarrage automatique désactivé (§6, §10) et la fenêtre du kit de récupération (§8) existent et ont été exercées manuellement ;
- l'impression réelle du kit a été effectuée sur une imprimante physique et le risque de spouleur documenté (§8.3, §14.7) ;
- le comportement du presse-papiers a été observé dans une session complète, historique activé, avec un gestionnaire tiers installé (§13, §14.12) ;
- **le critère du §8.4 est satisfait sans exception : la création de coffre par le CLI est explicitement verrouillée derrière un indicateur de développement, et `sidvault init` invoqué sans cet indicateur refuse.** Ce point ne se substitue à aucun des précédents ni n'admet d'exception ;
- chacune des sondes du §14 — y compris les cinq ajoutées lors de la présente révision, §14.8 à §14.12 — a rendu un verdict, favorable ou non : un repli documenté et appliqué compte comme un critère satisfait, une sonde simplement non exécutée ne compte jamais comme telle.

Ce critère est délibérément fait de constats humains consignés, pas de tests automatisés au vert : §13 explique pourquoi, et prétendre le contraire reviendrait à gonfler une preuve qui n'existe pas.

---

## 16. Décisions restant à prendre

1. **Le fichier scellé doit-il porter un numéro de version de format**, à l'image du coffre lui-même, pour permettre une évolution du schéma sans casser les enrôlements existants ? Coût faible maintenant (un octet), coût de migration non trivial après coup.
2. **Que doit afficher la fenêtre de déverrouillage pendant qu'elle attend le résultat d'une opération Hello**, dont la latence va de l'instantané à plusieurs secondes ? Ergonomie, pas sécurité.
3. **Faut-il un délai maximal au-delà duquel l'agent abandonne une invite Hello restée sans réponse** ? Une invite orpheline n'est pas un risque en soi, mais peut geler la fenêtre de façon confuse pour l'utilisateur suivant.
4. **La révocation d'un keyslot de machine orphelin doit-elle être proposée au premier déverrouillage suivant l'échec, ou seulement dans un panneau de gestion des machines enrôlées ?** Le keyslot est inerte dans les deux cas.
5. **Ré-authentification devant les opérations sensibles.** `sidvault-core` n'expose aucune méthode permettant de revérifier les identifiants courants sans repasser par tout le déverrouillage (`docs/j2a-spec.md` §10, point 1). Une fois ce manque comblé, J2b devra décider si le changement de mot de passe maître et la révocation de keyslot passent derrière une invite Hello — c'est le placement le plus naturel de cette défense, et il n'est pas conçu ici.
6. **Le seam d'écriture atomique de J2a doit-il couvrir aussi `machine.sealed`**, ou celui-ci garde-t-il son propre chemin d'écriture ? Le §3.2 impose un chemin de code distinct pour éviter toute fusion avec le pipeline de rotation ; reste à décider si les deux peuvent partager la même primitive de bas niveau sans rouvrir ce risque.
7. **Le format d'affichage des identifiants d'entrée** retenu par le client en ligne de commande doit être aligné avec celui de l'interface graphique (J3), pour qu'un identifiant copié depuis l'une soit reconnu par l'autre.
8. **Faut-il généraliser `RequestUnlockWindow` en une demande « fais apparaître ta fenêtre native pour tel motif » ?** Aujourd'hui, un client `Renderer` ne peut demander l'apparition de la surface native que pour le déverrouillage ; pour l'enrôlement, la réparation d'enrôlement et le désenrôlement (§3.3, §3.5, §3.6), il ne peut que renvoyer l'utilisateur vers l'icône de barre système, ce qui est correct mais rugueux. Un message généralisé porterait un motif — jamais un secret — et resterait donc conforme au critère de capacité. Non tranché ici : ajouter un champ d'énumération à un message de contrôle est additif, tandis que le retirer ne l'est pas, et J2b n'a pas besoin de cette commodité pour être terminé.
