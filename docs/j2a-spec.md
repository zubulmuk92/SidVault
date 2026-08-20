# SidVault — Spécification du jalon J2a

**Date :** 2026-08-17
**Statut : document de planification, en partie dépassé par le code livré.** Voir « Divergences connues » ci-dessous avant de s'y fier.
**Portée :** `sidvault-agent` hors session de bureau, `sidvault-proto`, client `sidvault` (CLI)
**Document liant :** `docs/design.md`. En cas de divergence, `docs/design.md` prévaut, sauf sur les points que la présente spécification amende explicitement et qui ont été reportés dans le document liant.

> ## Ce que ce document est, et ce qu'il n'est pas
>
> C'est la spécification **telle qu'elle a été écrite avant l'implémentation**.
> Elle est conservée parce qu'elle explique des choix que le code ne raconte
> pas — pourquoi une machine à états plutôt qu'un verrou, pourquoi une classe de
> confiance par capacité. Elle n'a **pas** été réécrite au fil des livraisons.
>
> **Là où elle contredit le code, le code a raison**, et `docs/design.md` est le
> document tenu à jour. Une spécification de jalon périmée qui se lit comme une
> référence est plus nuisible qu'une spécification absente : on y cherche la
> vérité et on y trouve une intention abandonnée.
>
> ### Divergences connues
>
> - **`RequestUnlockWindow` attend l'issue du déverrouillage.** Le §5.2 décrit une
>   réponse immédiate « demande reçue » qui n'attend pas ; la réponse livrée porte
>   le résultat. Le tableau des messages le donne encore pour `NotYetSupported`.
> - **`OriginNotAuthorized` n'existe pas.** Un refus d'origine se rend par
>   `ClientNotAllowed`, ajouter une variante d'erreur cassant la compilation de
>   quatre crates qui les épuisent. Les quatre raisons de refus ne sont
>   distinguées que dans le journal local de l'agent.
> - **La limitation de débit des tentatives de déverrouillage est livrée**, alors
>   qu'elle y figure comme différée.
> - **Le protocole compte plus de messages que ce document n'en énumère** :
>   `FillCredential` et `RevealTotpConfig` sont arrivés après lui.
> - **Le tableau des commandes du §6.2** décrit un CLI (`status`, `unlock`,
>   `lock`, `keyslot list`, `--json`, `--field`) qui n'a jamais été livré sous
>   cette forme.
> - **`FillArgs` porte deux origines**, celle du cadre et celle du document de
>   premier niveau, là où le §5.2 n'en prévoyait qu'une structurée autrement.
> - **`CreateVault` et `ConfirmVaultCreation` (§6.5) n'ont jamais été
>   implémentés.** `sidvault init` construit le coffre lui-même en mode direct
>   (`crates/sidvault-cli/src/commands/init.rs`), au lieu d'envoyer ces
>   messages à l'agent par le pipe, et affiche le kit dans sa propre fenêtre
>   native (`crates/sidvault-cli/src/recovery_kit/`) plutôt que de le
>   déléguer à une fenêtre de l'agent. Ce n'est donc pas le « chemin
>   temporaire » que ce paragraphe annonçait comme devant être retiré ou
>   verrouillé une fois J2b livré : ce chemin-là n'a jamais existé dans le
>   code. `docs/design.md` §13 en tenait deux exigences ouvertes, closes
>   depuis pour cette raison.

---

## 1. Contexte et frontière

Le jalon J2 construit `sidvault-agent`, le processus résident qui détient le coffre déverrouillé, possède seul toute l'entrée-sortie fichier, et sert un named pipe à des clients sans secret (`docs/design.md` §3, §11). Il est découpé en deux sous-jalons selon un critère unique et vérifiable : **la nécessité d'une session Windows interactive réelle**.

**La règle du fichier-clé, énoncée à sa vraie portée et non plus comme un absolu.** Elle tient en deux phrases, et aucune des deux ne parle de « l'agent ne lit jamais » :

1. **Aucun message du protocole ne porte de chemin de fichier** (§2.1, §5.2 point 4) — dans aucun sens, à une seule exception sortante et purement diagnostique, nommée au §2.1. Un client ne peut donc jamais désigner à l'agent un fichier à ouvrir ou à écrire.
2. **Aucun client ne fait d'entrée-sortie sur le fichier-clé pour le compte de l'agent.** Le fichier-clé (256 bits) transite en octets bruts par le protocole ; quand c'est un client `Terminal` qui le lit ou l'écrit, il le fait pour **son propre** compte, sur un chemin que l'utilisateur lui a donné en argument et que l'agent ne voit jamais — à la création (`--keyfile-out`, §6.5) comme au déverrouillage (`--keyfile <chemin>`, §6.2).

**Ce que ces deux règles n'interdisent pas, et ce qu'une rédaction antérieure a fermé par erreur.** L'agent peut lire lui-même un fichier-clé que l'utilisateur vient de désigner dans **sa propre fenêtre native** (`docs/j2b-spec.md` §5.3), et peut rendre en QR code, dans sa propre fenêtre du kit, des octets de fichier-clé qu'il a lui-même tirés du CSPRNG et qui n'ont jamais touché le disque (`docs/j2b-spec.md` §8.2). Ce n'est pas un client qui fait de l'entrée-sortie à sa place : c'est l'agent qui agit sur un geste direct de l'utilisateur, sur sa propre surface, sans qu'aucun chemin n'ait traversé le pipe. La rédaction précédente posait ici un absolu — « ni lu ni écrit par l'agent » — qui fermait la **seule** voie de déverrouillage des classes `Renderer` et `Browser` sur machine non enrôlée : `RequestUnlockWindow` (§5.2) n'ouvre rien d'autre que cette fenêtre native, et un agent à qui l'on interdit de lire un fichier-clé ne peut alors déverrouiller pour elles sur aucune machine non enrôlée. L'absolu était faux ; il est remplacé par les deux règles ci-dessus, qui protègent la propriété réellement visée sans fermer ce chemin. Cette même rédaction citait par ailleurs §6.5 pour une explication que cette section ne contient pas ; les renvois exacts sont ceux donnés ci-dessus.

**J2a — ce qui se vérifie sans bureau interactif.** Cycle de vie du fichier coffre, machine à états de verrouillage, serveur de pipe sécurisé, protocole `sidvault-proto`, et un client en ligne de commande `sidvault` qui rend l'agent vérifiable de bout en bout avant qu'aucune interface graphique n'existe.

**J2b — ce qui exige un bureau interactif.** Windows Hello et le scellement TPM, l'icône de barre système, la fenêtre de déverrouillage native, l'impression du kit de récupération, les notifications réelles de session et d'alimentation, et l'hygiène du presse-papiers. Spécifié en `docs/j2b-spec.md`.

### 1.1 La frontière n'est pas là où on la croit

Pour trois déclencheurs de verrouillage sur cinq — verrouillage de la station, fermeture de session, mise en veille — la frontière ne passe pas entre « la transition » et « le reste », mais entre **qui produit l'événement** et **qui y réagit**. La portion Win32 qui s'abonne à l'API système et traduit un message Windows en valeur d'énumération est J2b ; la réaction à cette valeur — verrouiller, effacer, notifier les clients — est du code J2a ordinaire, exercé par injection directe de l'événement. Cette frontière n'est pas un artifice de découpage : c'est celle que la conception impose de toute façon, puisque la machine à états est écrite comme une fonction pure (§3).

### 1.2 Principe de méthode : injecter plutôt que lire

`sidvault-core` (J1) tient sa testabilité déterministe d'un principe simple : rien n'est lu depuis l'environnement d'exécution — le temps et l'aléa sont des paramètres, jamais des appels globaux. J2a étend cette discipline à un composant qui, lui, a une vraie horloge, un vrai système de fichiers et de vrais événements système. Quatre portes d'entrée non déterministes sont abstraites derrière des traits :

| Abstraction | Ce qu'elle fournit | En production | En test |
|---|---|---|---|
| `Clock` | `now_ms()` | `GetTickCount64` | compteur manipulable |
| `IdleSource` | durée depuis la dernière entrée utilisateur | `GetLastInputInfo` | valeur imposée |
| canal `LockTrigger` | événements de verrouillage reçus | couche Win32 (J2b pour la production réelle) | injection directe |
| `AtomicWrite` | écrire le temporaire, le rendre durable, le faire apparaître | trois appels Win32 déjà nécessaires | panne injectée à un point nommé |

Le transport du serveur de pipe est en outre exprimé en `AsyncRead + AsyncWrite` plutôt qu'en type de pipe concret, ce qui permet d'exercer toute la logique de dispatch et le fuzzing de séquences sur un flux en mémoire.

**Ce qui n'est délibérément pas injecté.** La résolution PID → chemin → empreinte du §4.2 est testée avec les vraies API Win32, sans abstraction : elle ne coûte rien à exécuter en intégration continue, et l'abstraire retirerait exactement ce que le test doit vérifier. Injecter par principe ce qui n'a pas besoin de l'être dégrade la fidélité du test aussi sûrement que lire l'environnement par accident.

---

## 2. Cycle de vie du fichier

`sidvault-core` n'a aucune entrée-sortie : `LockedVault::parse` prend une tranche d'octets, `UnlockedVault::serialize` en rend une. Tout ce qui se trouve entre les deux est spécifié ici.

Deux garanties du noyau fondent tout le reste : `serialize()` produit **un seul `Vec<u8>` déjà entièrement chiffré** — aucun appelant ne peut obtenir un état intermédiaire en clair — et `parse()` distingue déjà par son type d'erreur un fichier structurellement malformé, un échec de correspondance de facteurs et un échec d'authentification AEAD (§2.5).

### 2.1 Disposition sur disque

Racine : `%LOCALAPPDATA%\SidVault\`. Un coffre par profil Windows, à un chemin fixe : **aucun message du protocole ne porte de chemin de fichier entrant** — aucun client ne peut désigner à l'agent un fichier à ouvrir, à écrire ou à restaurer (§5.2 point 4).

**L'unique valeur ressemblant à un chemin qui traverse jamais le pipe, et pourquoi elle ne rouvre rien.** L'erreur `WriteConflict` (§2.4, §5.3) nomme le fichier de conflit qu'elle vient de produire. C'est une valeur **sortante**, jamais entrante ; c'est un **nom de fichier** dans le répertoire fixe ci-dessus, que le client ne choisit pas et ne peut pas influencer ; et aucun message ne l'accepte en retour. Ce que la règle protège — qu'un client ne puisse jamais désigner ce que l'agent ouvre — reste entier. Dire le nom du fichier est le minimum sans lequel l'utilisateur ne saurait pas où sont passés ses changements ; le taire n'aurait protégé personne.

| Chemin | Contenu | Absent | Corrompu |
|---|---|---|---|
| `vault.svault` | Le coffre, format `docs/format-svault.md` | État `Aucun coffre` (§3.1) | Détection à quatre voies (§2.5) → restauration, ou mise à jour de SidVault |
| `backups\` | Répertoire de rotation | Recréé au prochain enregistrement | Fichiers hors motif de nommage individuellement ignorés |
| `backups\vault-<AAAAMMJJThhmmssZ>-g<génération>.svault` | Copie horodatée, octets identiques à un `vault.svault` historique | — | Jamais proposé à la restauration |
| `config.toml` | Réglages non secrets (§2.6) | Valeurs par défaut codées en dur | Avertissement, valeurs par défaut, jamais de blocage |
| `state.toml` | Dernière génération vue, compteur d'échecs (§2.6) | Traité comme « aucun historique connu » | Réinitialisé à l'état neutre, ne bloque jamais le déverrouillage |
| `machine.sealed` | Secret de machine scellé — artefact **J2b** | Machine non enrôlée (`docs/design.md` §4.3) | Traité comme absent |
| `vault.svault.tmp.<aléa>` | Temporaire d'écriture atomique | N/A | Orphelin nettoyé au démarrage suivant par un balayage qui ne retient **que** ce motif exact — il ne touche jamais un `vault.svault.conflict-*` (ligne suivante), qui n'est pas un orphelin mais un changement en attente (§2.4) |
| `vault.svault.conflict-<AAAAMMJJThhmmssZ>` | Changement resté non appliqué après détection d'un conflit de génération (§2.4), chiffré comme le coffre, jamais dans `backups\` | Aucun tant qu'aucun conflit n'est survenu | Ignoré par toute lecture automatique ; jamais restauré ni fusionné sans intervention. Ce que J2a en fait exactement — l'écrire, en nommer le fichier dans l'erreur, l'y laisser — est au §2.4 ; sa résolution est une exigence reportée (`docs/design.md` §13) |

**Pourquoi `%LOCALAPPDATA%` et non `%APPDATA%`.** `%APPDATA%` (Roaming) est répliqué par les profils itinérants Active Directory et par la redirection de dossiers en entreprise. Y placer le coffre ferait vivre, pour une catégorie entière d'utilisateurs professionnels, chaque coffre dans un dossier synchronisé — non comme un cas limite choisi par l'utilisateur, mais comme la conséquence mécanique du placement. Or c'est exactement la situation qui produit le scénario le plus dangereux de ce document (§2.4 : deux agents, chacun légitimement persuadé d'être seul, écrasement silencieux, aucune erreur levée). `machine.sealed` ne doit de toute façon jamais être répliqué (`docs/design.md` §7.2), et le projet exclut explicitement toute synchronisation native (§10 du document liant). `%LOCALAPPDATA%` est donc le seul placement cohérent avec ce que le projet promet par ailleurs.

**Conséquence pratique à ne pas laisser implicite : le coffre n'est pas sauvegardé automatiquement en dehors de la machine.** `%LOCALAPPDATA%` ne fait partie d'aucun profil itinérant et n'est couvert par aucune synchronisation de dossier connu (OneDrive Bureau/Documents/Images ou équivalent) : c'est précisément ce qui écarte le scénario à deux écrivains ci-dessus, mais cela signifie aussi que la perte de la machine — vol, panne disque, réinitialisation du profil — perd le coffre sans qu'aucun mécanisme du système d'exploitation n'en ait jamais conservé de copie ailleurs. La rotation de `backups\` (§2.3) ne compense pas cette absence : elle vit sur le même volume et disparaît avec lui. Sauvegarder `vault.svault` — au sens d'en garder une copie hors de cette machine — est une démarche que l'utilisateur doit entreprendre lui-même ; l'outil ne le fait pas à sa place, par construction (§10 du document liant, « pas de sync native »).

Deux principes transversaux :

1. **`machine.sealed` ne passe jamais par le pipeline d'écriture du coffre** et n'est jamais copié dans `backups\`. Il a son propre chemin d'écriture, plus simple, précisément pour qu'il ne soit jamais tentant de fusionner les deux.
2. **Aucun fichier de cette arborescence ne contient de secret en clair.** `vault.svault`, ses sauvegardes et `machine.sealed` sont des sorties de primitives AEAD ou du sous-système NCrypt. `config.toml` et `state.toml` en sont structurellement incapables (§2.6).

### 2.2 Écritures atomiques

Une écriture atomique correcte a trois étapes de durabilité distinctes, et en confondre deux est l'erreur la plus commune :

1. **Durabilité du contenu.** `FlushFileBuffers` sur le handle du temporaire, **avant** de le fermer et **avant** tout renommage. Ni `ReplaceFileW` ni `MoveFileExW` ne le font à la place de l'appelant : les deux garantissent l'atomicité du renommage, jamais la durabilité de ce qui a été écrit avant par un handle distinct.
2. **Durabilité du renommage.** `REPLACEFILE_WRITE_THROUGH` / `MOVEFILE_WRITE_THROUGH`.
3. **Durabilité de l'entrée de répertoire.** `FlushFileBuffers` sur un handle du répertoire parent après le renommage. Fait systématiquement par prudence, sans qu'aucun raisonnement de cette spécification n'en dépende — son omission ne déplacerait le point de coupure possible que de quelques instants, cas déjà couvert par la rotation.

Séquence retenue pour une mise à jour :

```
1. CreateFileW(vault.svault.tmp.<aléa>, GENERIC_WRITE, FILE_SHARE_READ, CREATE_NEW)
2. WriteFile(octets de serialize())          — un seul appel, le noyau ne produit pas de flux
3. FlushFileBuffers(handle_tmp)
4. CloseHandle(handle_tmp)
5. copie de l'ancien vault.svault vers backups\  (meilleur effort, §2.3)
6. relecture de la génération sur disque et comparaison (§2.4)
7. ReplaceFileW(vault.svault, tmp, NULL, REPLACEFILE_WRITE_THROUGH)
8. FlushFileBuffers sur le répertoire parent  (meilleur effort)
```

**`ReplaceFileW` plutôt que `MoveFileExW`.** Les deux sont atomiques pour le renommage sur un même volume NTFS. Le choix se joue sur ce qui arrive si la destination est momentanément ouverte par un tiers — antivirus, indexeur, client de synchronisation. `MoveFileExW` exige que tout handle ouvert sur la destination autorise `FILE_SHARE_DELETE`, ce que beaucoup d'outils ne demandent pas ; `ReplaceFileW` est conçu par Microsoft exactement pour ce cas.

**`lpBackupFileName = NULL`.** `ReplaceFileW` ne gère qu'une seule copie de secours par appel alors que la rotation peut en exiger jusqu'à `backup_count` (§2.6, dix par défaut) : le code de rotation doit exister de toute façon. L'y coupler lierait en plus la réussite de l'écriture *critique* à la santé du répertoire `backups\` — trois codes d'erreur documentés y laissent un état disque de sémantique incertaine. Séparer les deux domaines de panne est plus sûr que d'en faire dépendre le succès l'un de l'autre.

**Exception assumée : la première écriture.** `ReplaceFileW` exige que le fichier remplacé existe. À la création il n'existe pas : ce seul cas utilise `MoveFileExW(tmp, vault.svault, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`. C'est la seule branche à deux chemins de tout le pipeline, assumée explicitement plutôt que masquée par un chemin unique artificiel.

**Ce qu'une coupure peut et ne peut pas produire.** Elle ne peut jamais produire un `vault.svault` mélangeant les octets de deux versions : le renommage est une opération sur les métadonnées du volume, pas sur le contenu. Avant l'étape 7, le fichier reste intact à sa génération précédente, et il ne subsiste qu'un temporaire orphelin, nettoyé au démarrage suivant. Après l'étape 7, il contient la nouvelle version complète. Il n'existe pas d'état intermédiaire stable.

**Réserve honnête.** Ces garanties supposent que le contrôleur de stockage respecte réellement l'ordre de vidage demandé. Un disque qui mentirait sur l'achèvement de son propre cache d'écriture — défaut connu de l'industrie, pas propre à Windows — pourrait faire revenir l'état après coupure à *avant* le renommage plutôt qu'à un état corrompu. La propriété binaire tient, sa frontière temporelle recule.

### 2.3 Rotation des sauvegardes

Nommage : `backups\vault-<AAAAMMJJThhmmssZ>-g<génération>.svault`, horodatage UTC ISO 8601 compact, qui trie lexicographiquement dans l'ordre chronologique. Le suffixe de génération est un confort de lecture et un index rapide, **jamais une source de vérité** : au moment de restaurer, la génération est relue dans l'en-tête du fichier. Un nom de fichier vaut ce que vaut un `label_id` de keyslot — un indice, jamais une garantie, puisque quiconque peut renommer un fichier dans ce répertoire.

**Sauvegarder avant, jamais après.** Une coupure entre la copie et le remplacement laisse une entrée de rotation redondante — aucune perte. L'ordre inverse laisserait une fenêtre où le nouveau contenu est en place sans qu'aucune sauvegarde de l'état précédent n'existe. L'ordre retenu est strictement dominant : son pire cas est une copie superflue. La copie se fait par `CopyFileW` des octets déjà chiffrés, sans re-sérialisation.

**Purge.** Après ajout, ne retenir que les noms correspondant exactement au motif attendu — un nom étranger dans ce répertoire n'est **jamais** supprimé automatiquement, l'agent ne détruit que ce qu'il a produit — trier, garder les `backup_count` plus récentes (§2.6, dix par défaut). Meilleur effort : un échec est journalisé sans jamais faire échouer l'enregistrement du coffre.

**Répertoire inaccessible ou plein.** Conséquence directe de l'ordre retenu : l'étape 5 est la seule étape non bloquante du pipeline. Son échec est journalisé et signalé par un indicateur discret et persistant, jamais par une boîte de dialogue bloquante — le design n'accepte de friction délibérée qu'à un seul endroit (§6.3 du document liant) et ce n'en est pas un. Coût assumé : un coffre peut fonctionner un temps sans sauvegarde fraîche sans que l'utilisateur en soit averti de façon insistante.

**Tension consignée, non tranchée.** Le document liant impose une rotation à *chaque écriture*. Tant qu'une écriture correspond à une action utilisateur, dix copies couvrent dix décisions réelles. Un import en masse (v1.1) consommerait tout le quota en quelques secondes, ne couvrant plus qu'une poignée de minutes d'historique — protection nulle contre un ransomware à détection lente. La règle du document liant n'est pas affaiblie ici ; le coût est signalé pour que le jalon qui ajoutera l'import en tienne compte, éventuellement par une rétention étagée.

### 2.4 Contrôle de concurrence optimiste

Le mutex d'instance unique (§2.7) est un objet local. Si le répertoire du coffre se trouve, par choix explicite de l'utilisateur, dans un espace répliqué entre deux machines, **chaque machine acquiert son propre mutex sans jamais détecter l'autre** : deux agents déverrouillés en parallèle, chacun capable d'écrire une version parfaitement valide et authentifiée, le dernier écrasant silencieusement le travail du premier sans que rien ne casse au sens du §2.5.

**Mitigation retenue, adoptée comme décision de projet : le compteur de génération est réutilisé comme contrôle de concurrence optimiste.** Immédiatement avant le remplacement atomique (étape 6 du §2.2), l'agent relit la `generation` réellement présente sur disque et la compare à celle du coffre chargé en mémoire. Si elles diffèrent, un autre écrivain est passé : l'agent **refuse d'écraser**, préserve ses changements en attente dans `vault.svault.conflict-<horodatage>` — chiffré comme le reste, jamais dans `backups\` pour ne pas polluer la rotation légitime — et signale un conflit explicite, non automatiquement résoluble.

**Ce que devient le temporaire déjà écrit, à ne pas laisser implicite.** À l'instant où le conflit est détecté (étape 6), le fichier `vault.svault.tmp.<aléa>` des étapes 1 à 4 est déjà intégralement écrit et vidé sur disque : ses octets **sont** les changements en attente. Le pipeline ne les réencode donc pas une seconde fois dans un nouveau blob — il **renomme** ce même temporaire en `vault.svault.conflict-<horodatage>`, un renommage atomique sur le même volume, exactement comme l'aurait fait l'étape 7 si elle avait pu procéder. Aucune double sérialisation, aucune fenêtre où le contenu existerait sous deux noms à la fois.

**Quelle erreur protocolaire le signale.** Toute requête déclenchant une écriture — `ConfirmVaultCreation`, `CreateEntry`/`UpdateEntry`, `DeleteEntry`, `AddKeyslot`/`RemoveKeyslot`/`ChangeMasterPassword` — peut recevoir `WriteConflict` en réponse (§5.2, §5.3) : le changement demandé est préservé chiffré dans le fichier de conflit ci-dessus, jamais appliqué à `vault.svault`, jamais perdu.

**Ce que J2a fait du fichier de conflit, en toutes lettres, parce que deux sections renvoyaient jusqu'ici à des sections qui ne le disaient pas.** J2a fait exactement trois choses, et aucune quatrième :

1. il **écrit** le fichier — par le renommage du temporaire décrit ci-dessus, donc sans re-sérialiser quoi que ce soit ;
2. il en **nomme le fichier** dans l'erreur `WriteConflict` renvoyée au client — le nom seul, le répertoire étant fixe et connu (§2.1), et c'est la seule valeur ressemblant à un chemin que le protocole transporte jamais ;
3. il **l'y laisse**. Il ne le lit jamais, ne le fusionne jamais, ne le propose jamais à la restauration, ne le supprime jamais et ne le compte jamais dans la rotation (§2.3) : le balayage des orphelins du §2.1 exclut explicitement ce motif.

**Ce que J2a ne fait donc pas, et qui appartient à un autre jalon.** Il n'existe en J2a aucun message pour lister, ouvrir, comparer, fusionner ou supprimer un fichier de conflit, et il n'en existera pas ici : ce parcours est de la même nature que la restauration guidée d'une sauvegarde (§2.5.1) — il exige une interface qui montre ce qu'elle va écraser avant de l'écraser, pas un appel de pipe scriptable. Il est **reporté explicitement, avec son jalon propriétaire, dans les exigences reportées de `docs/design.md` §13**. Jusque-là, la seule voie est manuelle et hors produit : le fichier est un coffre `.svault` complet et autonome, ouvrable avec les identifiants de la requête qui l'a produit, y compris par `docs/reference-reader.py`. La conséquence à ne pas masquer : un utilisateur qui accumule des conflits accumule des fichiers que rien ne nettoie, et c'est le comportement voulu — l'agent ne détruit que ce qu'il sait pouvoir détruire sans perte (§2.3).

Ce n'est pas ce pour quoi le compteur a été conçu (`docs/design.md` §4.6 : détecter un retour en arrière), mais le champ s'y prête sans changement de format, parce qu'une écriture concurrente non détectée produit exactement le même symptôme observable qu'un retour en arrière. Il n'existe aucune fusion possible pour un index et des corps chiffrés opaques, et il ne peut structurellement pas en exister sans compromettre le chiffrement — c'est une limite qui découle directement de la contrainte « zéro serveur », pas un défaut.

**Fenêtre résiduelle.** Entre la relecture de la génération et l'aboutissement de `ReplaceFileW` subsiste une fenêtre microscopique où une écriture strictement simultanée passerait inaperçue. Elle n'est pas fermée et ne peut pas l'être sans un arbitre externe que la contrainte « zéro serveur » exclut.

### 2.5 Récupération

Le document liant (§8) dit correctement qu'un échec d'authentification AEAD est distingué d'un mauvais mot de passe. La distinction utile est en réalité **à quatre voies**, et l'agent se branche sur chacune séparément :

| Erreur du noyau | Quand | Ce que l'agent fait |
|---|---|---|
| `BadMagic`, `Malformed`, `ReservedFieldSet`, `InvalidKdfParams` | Avant toute tentative de mot de passe | Fichier corrompu ou étranger. Signaler l'état des sauvegardes disponibles dans `backups\` (horodatage, génération, §2.3) sans même demander un mot de passe — **restauration guidée différée à J3, §2.5.1** : à ce stade, seule une copie manuelle du fichier par l'utilisateur peut la réaliser. |
| `UnsupportedVersion(v)` | Avant toute tentative de mot de passe | **Jamais une corruption, et jamais une proposition de restauration.** Coffre écrit par une version plus récente de SidVault : le remède est de mettre SidVault à jour, comme le dit §5.3. Le fichier est intact et le restera. |
| `NoMatchingKeyslot` | Avant toute tentative de déchiffrement d'un keyslot — le coffre ne porte structurellement **aucun** keyslot du type de facteurs fourni | Signal non ambigu : ce type de facteur (récupération retirée, machine non enrôlée) n'existe pas sur ce coffre — à ne jamais confondre avec un mauvais mot de passe (voir `IntegrityFailure` ci-dessous). Proposer le chemin adapté (enrôlement, autre facteur) plutôt qu'une nouvelle tentative du même facteur. Un agent qui veut éviter d'atteindre ce cas peut le vérifier par avance, en clair et sans déverrouiller, via `keyslot_kinds()` / `has_machine_slot()` (§4.3). |
| `IntegrityFailure` | Un keyslot du bon type existe mais aucun ne s'ouvre avec les facteurs fournis (mauvais mot de passe, mauvais fichier-clé, mauvais secret de machine) — décidé **avant** que la clé de coffre n'existe, à la seule phase de résolution des facteurs | Signal non ambigu de facteurs incorrects : nouvelle tentative, temporisation exponentielle (§3.7). Ne jamais annoncer une corruption sur un `IntegrityFailure` : cette variante ne peut plus être atteinte qu'à la phase de résolution des facteurs, jamais après (voir `VaultCorrupted` ci-dessous). |
| `VaultCorrupted` | Un keyslot s'est ouvert — la clé de coffre est retrouvée avec succès — mais l'index chiffré n'authentifie pas ensuite, ou l'index et les corps d'entrées décrivent des ensembles différents | Diagnostic de corruption fiable : quiconque l'observe détient déjà la clé de coffre, donc rien ne fuit à un attaquant qui ne l'aurait pas. Afficher le message du document liant §8 (« Le fichier coffre a été modifié ou endommagé ») et signaler l'état des sauvegardes disponibles (§2.5.1) — c'est ici, et ici seulement, que cette proposition est fondée. |

**Pourquoi `IntegrityFailure` a cessé d'être un signal univoque de corruption, puis a cessé de l'être à nouveau une fois séparé.** Une version antérieure de `LockedVault::unlock` (`crates/sidvault-core`) faisait remonter `NoMatchingKeyslot` pour *tout* échec de déverrouillage, y compris un simple mauvais mot de passe sur un keyslot existant — un premier défaut, corrigé en distinguant correctement « aucun keyslot de ce type » de « un keyslot de ce type existe mais aucun ne s'ouvre ». Cette correction en a introduit un second, plus subtil : elle faisait remonter `IntegrityFailure` aussi bien pour un mauvais mot de passe que pour un index corrompu ou incohérent avec les corps d'entrées une fois la clé de coffre retrouvée — deux diagnostics aux conséquences opposées (retenter la saisie contre proposer une restauration) recouverts par une seule variante. Une version antérieure de cette section recommandait de vivre avec cette ambiguïté en mappant systématiquement vers un échec de saisie, ce qui rendait une vraie corruption définitivement indétectable. Ce second défaut est corrigé à son tour : les deux phases d'`unlock` où il peut apparaître — l'authentification de l'index et le contrôle de cohérence index/corps — se produisent strictement après la résolution des facteurs, et ne renvoient donc plus jamais `IntegrityFailure`, mais la troisième variante ci-dessus, `VaultCorrupted`. Le noyau distingue désormais les trois causes qu'il a toujours eu l'occasion de distinguer ; ce n'était pas moins de mécanisme qu'il fallait, mais un tri plus fin des points de retour existants.

**Pourquoi `UnsupportedVersion` a sa propre ligne.** Le regrouper avec les cas malformés — ce que faisait la première rédaction de ce tableau — proposait à l'utilisateur de **remplacer un fichier parfaitement sain par une sauvegarde plus ancienne**, c'est-à-dire de perdre volontairement tout ce qu'une version plus récente y avait écrit, pour un diagnostic faux. Le scénario n'a rien d'hypothétique : le document liant §7.5 exclut toute mise à jour automatique et chaque binaire se met à jour séparément, si bien qu'un coffre ouvert un jour par une version récente puis relu par une version plus ancienne — machine secondaire, retour en arrière après un problème, installation par winget d'un côté et compilation locale de l'autre — est un chemin normal, pas un accident rare. Le numéro de version lu dans l'en-tête est affiché tel quel (il n'est pas un secret), et **aucune sauvegarde n'est proposée sur ce chemin** : le seul geste offert est de mettre SidVault à jour. Le protocole exprime déjà cette distinction par une erreur dédiée, `UnsupportedVaultFormat { version }` (§5.3).

**Présentation des sauvegardes.** Lire seulement l'en-tête de chaque copie (aucun déchiffrement nécessaire) pour afficher horodatage et génération, en présentant explicitement cette génération comme un indice non vérifié tant que le fichier n'a pas été ouvert. Une sauvegarde antérieure à un changement de mot de passe ne s'ouvrira pas avec le mot de passe courant : c'est correct et attendu, chaque sauvegarde étant un fichier autonome avec son propre jeu de keyslots.

**Avertissement de retour en arrière.** `state.toml` porte `last_seen_generation`, mis à jour chaque fois que l'agent lit avec succès l'en-tête d'un coffre valide. Si la génération d'une sauvegarde choisie lui est inférieure, un avertissement explicite est affiché. Ce fichier est écrit par le même processus, avec les mêmes droits, que le coffre qu'il est censé contredire : il est donc **aussi attaquable que lui** — c'est l'aveu déjà fait par le document liant §4.6 pour le compteur lui-même, appliqué ici à l'endroit précis où l'état externe est stocké. Il protège contre la restauration accidentelle et contre un malware qui l'ignore, pas contre un attaquant qui le vise.

**Pourquoi cet état doit être persisté et non gardé en RAM.** Le scénario que le document liant cite comme motivation — l'utilisateur restaurant par erreur la mauvaise des sauvegardes rotatives (§2.3, dix par défaut) — implique presque toujours un redémarrage de l'agent entre le remplacement du fichier et sa relecture. Une mémorisation vivant seulement le temps d'une session **ne détecterait jamais** le seul cas non adversarial que le mécanisme existe pour couvrir.

### 2.5.1 Restauration : ce que J2a livre, et ce qui est différé à J3

**Le keyslot 1 — la clé de récupération, raison d'être du kit imprimé (`docs/design.md` §4.2, §4.8) — n'est aujourd'hui joignable par aucun chemin.** `Unlock` (§5.2) n'accepte qu'un mot de passe maître accompagné soit du fichier-clé, soit de Windows Hello sur machine enrôlée : aucun champ ne porte une clé de récupération autonome. La commande `sidvault unlock` (§6.2) reflète cette même limite — `--keyfile <chemin>`, rien d'équivalent pour la récupération. Et le tableau ci-dessus, comme `docs/design.md` §8, ne fait que *signaler* qu'une sauvegarde existe : aucun message du catalogue (§5.2) ne la liste, n'en sélectionne une, ni n'en déclenche la restauration — et §5.2 point 4 interdit explicitement toute restauration par chemin de fichier, ce qui ferme la seule autre voie qu'un contournement aurait pu emprunter.

**Ce n'est pas un oubli sans conséquence : c'est un report délibéré, décidé ici.** Ouvrir un coffre avec le keyslot 1 et guider le choix d'une sauvegarde sont deux parcours qui méritent une interface qui explique ce qu'elle fait avant de le faire — quelle sauvegarde, de quelle date, avec quel avertissement de retour en arrière (§2.5) — plutôt qu'un appel de pipe scriptable dont une erreur de sélection écraserait un coffre par un autre sans confirmation intelligible. Concevoir ce parcours *en passant*, dans un jalon dont la surface est un pipe et un terminal, produirait exactement ce que ce projet cherche à éviter ailleurs : un mécanisme dont personne n'a pensé le cas limite avant de l'écrire. Ce report est donc désormais consigné dans les exigences reportées de `docs/design.md` §13, avec **J3** comme jalon cible — la première surface interactive du projet, seule capable de porter cette conversation avec l'utilisateur.

**Ce que cela signifie concrètement jusqu'à J3 :**

- Un utilisateur qui a perdu son mot de passe maître **et** son fichier-clé, mais possède son kit de récupération papier, ne peut pas encore rouvrir son coffre avec SidVault seul. La seule voie de secours, hors produit, est de dériver manuellement la clé d'enveloppe du keyslot 1 avec `docs/reference-reader.py` ou un outil équivalent conforme à `docs/format-svault.md` §5.2 — ce que le script de référence rend possible par construction (`docs/design.md` §12), mais que le produit ne guide pas encore.
- La restauration d'une sauvegarde après corruption (le tableau ci-dessus) reste, jusqu'à J3, une opération manuelle hors du produit : copier soi-même un fichier de `backups\` par-dessus `vault.svault`, avec les mêmes précautions et le même avertissement de retour en arrière que §2.5 documente déjà pour l'agent lui-même.
- Rien de tout cela n'affaiblit le format ni le protocole : le keyslot 1 reste posé, chiffré et valide dès J1 ; ce qui manque est exclusivement un chemin d'usage, pas une propriété cryptographique.

### 2.6 Configuration et état

`config.toml` porte le délai d'inactivité (défaut 600 s), **le délai d'inactivité propre à l'état `Création en attente` (défaut 300 s, §3.1)**, le délai d'effacement du presse-papiers (défaut 20 s), le nombre de sauvegardes conservées (défaut 10) et l'option de verrouillage complet systématique (§3.2). Format TOML, cohérent avec l'engagement de sécurité par conception publique : un utilisateur technique doit pouvoir lire et modifier ses réglages sans outil dédié, ce qu'une clé de registre décourage sans apporter aucun bénéfice de sécurité réel.

**Ce qui empêche structurellement un secret d'y entrer.** Le schéma ne contient **que des entiers bornés et des booléens** — `idle_timeout_secs: u32` dans `[30, 3600]`, `pending_creation_timeout_secs: u32` dans `[60, 900]` (défaut 300, §3.1), `clipboard_clear_secs: u32` dans `[5, 120]`, `backup_count: u8` dans `[3, 50]`, `always_full_lock: bool` (défaut `false` — Verrouillé-session reste le comportement de base, §3.2).

**Pourquoi `pending_creation_timeout_secs` est borné plus haut que `idle_timeout_secs` en plancher et plus bas en plafond.** Sa borne basse (60 s) empêche de le régler si court que la lecture de l'avertissement du §6.5 devienne impossible ; sa borne haute (900 s) empêche de le régler assez long pour redevenir ce que ce minuteur existe pour interdire — une clé de coffre et une clé de récupération résidentes pendant des heures devant un écran de confirmation abandonné. Un réglage supérieur au délai d'inactivité ordinaire est explicitement autorisé par les bornes mais n'a aucun sens ; ce n'est pas rendu impossible, parce que le forcer exigerait une validation croisée entre deux champs, exactement le genre de règle qu'un fichier de configuration édité à la main gère mal. Aucun champ `String` ni `Vec<u8>` n'existe : là où les types du noyau *portent* un secret et le protègent par construction, ce type l'empêche en n'ayant nulle part où le loger. Toute extension future y introduisant une chaîne doit être un signal d'alerte en revue de code, au même titre qu'une nouvelle dépendance cryptographique.

Fichier absent ou illisible → valeurs par défaut, démarrage normal : la configuration est un confort, jamais une condition de démarrage. Fichier malformé → avertissement journalisé, valeurs par défaut pour la session, **et le fichier n'est pas réécrit automatiquement** : un utilisateur qui l'a modifié à la main doit pouvoir le corriger plutôt que le voir disparaître. Pas d'ACL au-delà de l'héritage NTFS du profil : un attaquant capable de l'allonger a déjà, par définition, les mêmes droits que l'utilisateur sur tout le reste.

`state.toml` porte `last_seen_generation` et le compteur d'échecs consécutifs avec l'horodatage du dernier échec. Un seul fichier d'état plutôt que deux : ces deux valeurs ont la même durée de vie, la même sensibilité (aucune) et le même besoin d'écriture atomique, et multiplier les petits fichiers annexes à côté du coffre multiplierait les chemins d'écriture à faire juste.

### 2.7 Instance unique

`CreateMutexW(NULL, TRUE, L"Local\\SidVault-Agent-<SID>")` au démarrage — un nom **distinct** de celui du pipe (`sidvault-<SID>`, §4.1) tant par le stem (`SidVault-Agent` contre `sidvault`) que par la casse ; les deux ne partagent que d'être scopés par le même SID utilisateur, ce qui suffit à l'objectif d'unicité par session sans exiger une identité de chaîne. Si `GetLastError() == ERROR_ALREADY_EXISTS`, le second processus **quitte immédiatement**, sans ouvrir le pipe, sans toucher au coffre, sans rien écrire.

Un mutex noyau plutôt qu'un fichier verrou porteur d'un PID : un fichier verrou laissé par un plantage — y compris par le `panic=abort` du document liant — survit et bloquerait à tort un redémarrage légitime, exigeant une suppression manuelle, ce que l'esprit du document liant refuse. Un PID stocké est en outre exposé à la même classe de recyclage que celle documentée pour la vérification du client du pipe. Un mutex nommé est libéré par le noyau quelle que soit la façon dont son propriétaire se termine : aucun code de nettoyage, aucun état résiduel possible.

---

## 3. Machine à états de verrouillage

La machine à états est **une fonction pure** `fn transition(state, event) -> (state, Vec<Effect>)`, jamais une paire de méthodes indépendantes « lire l'état » / « poser l'état » qui pourrait diverger. Toute la temporisation vit chez l'appelant, qui réconcilie un minuteur planifié avec une horloge injectée.

**Conséquence structurelle immédiate, à poser ici avant que le §3.2 ou le §3.3 ne s'y appuient : un événement porte sa propre provenance.** Puisque `transition` ne voit rien d'autre que l'état et l'événement, tout ce dont la décision dépend doit se trouver dans l'un des deux. Or la décision du §5.2 sur `Lock` en état `Création en attente` dépend de **qui** a envoyé le message : destructeur depuis la classe `Terminal`, sans effet depuis `Renderer` ou `Browser`. Le type d'événement le porte donc explicitement :

- **`Lock { classe }`** — la classe de confiance de la connexion émettrice, au sens du §4.3, telle que l'agent l'a établie à l'acceptation par le manifeste et l'empreinte. Elle n'est **jamais** auto-déclarée : aucun champ du protocole ne la porte, le serveur l'attache à l'événement à partir de la connexion elle-même, exactement comme il applique déjà le tableau d'autorisation du §5.2.
- **`ClientDisconnected { classe }`** — même provenance, même origine non falsifiable, pour la déconnexion.
- Tous les autres déclencheurs de verrouillage (inactivité, station, veille, fermeture de session, redémarrage) n'ont pas de classe : ils ne viennent d'aucun client. Ils portent, comme aujourd'hui, la seule distinction automatique/délibéré dont le §3.2 a besoin.

Faire porter la classe par l'événement plutôt que par un état ou un contexte extérieur est ce qui permet à la règle du §5.2 d'être vraie **de la fonction pure elle-même**, donc énumérable exhaustivement par les tests du §8.1, plutôt que d'être une politique appliquée quelque part en amont et invérifiable au niveau où la propriété est énoncée.

### 3.1 Les états

| État | Mémoire de l'agent | Sortie |
|---|---|---|
| **Aucun coffre** | rien | Création d'un coffre (§6.5) |
| **Création en attente** | `UnlockedVault` déjà construit — clé de coffre déjà résidente en mémoire verrouillée, keyslots fichier-clé et récupération déjà dérivés ; **rien écrit sur disque** (§5.2, `CreateVault`) | `ConfirmVaultCreation` (vers Déverrouillé) ou destruction (vers Aucun coffre, §3.2) |
| **Verrouillé** | rien | Machine enrôlée : mot de passe maître + Windows Hello (J2b). Sinon : mot de passe maître + fichier-clé |
| **Déverrouillé** | clé de coffre en mémoire verrouillée (`VirtualLock`), métadonnées en clair, corps encore chiffrés | tout déclencheur de verrouillage |
| **Verrouillé-session** | en J2a : rien. En J2b : copie de la clé scellée par le TPM | J2b : Windows Hello seul. En J2a : identique à Verrouillé |

**L'état `Aucun coffre` comblait un angle mort du document liant**, dont la table §7.2 ne connaissait que trois états supposant tous un coffre déjà existant. Le premier lancement précède logiquement l'état Verrouillé et `CreateVault` n'a sans lui aucun état de départ cohérent à décrire. Le document liant a depuis été amendé : sa table §7.2 porte désormais les **cinq** états ci-dessus, et cette section n'a plus à corriger un décompte divergent.

**`Création en attente` comblait un second angle mort, découvert dans cette même relecture : un cinquième état que ni la table du document liant ni la version précédente de celle-ci ne nommait**, alors que `ConfirmVaultCreation` (§5.2) l'exige déjà comme état requis et que `NoPendingVault` n'a de sens que s'il existe un état dont l'absence est signalée. Trois questions se posent pour tout état qui porte une clé de coffre résidente, et doivent recevoir une réponse explicite plutôt que de rester sous-entendues :

- **Le minuteur d'inactivité y tourne-t-il ?** **Oui — avec son propre délai, plus court que le délai ordinaire : 300 s par défaut** (`pending_creation_timeout_secs`, §2.6). La réponse précédente était « non », au motif que le routage du §3.2 ne concerne que l'état Déverrouillé, et elle était fausse au sens le plus littéral du raisonnement que ce document tient partout ailleurs : elle faisait du seul état portant **à la fois** une clé de coffre résidente **et** la clé de récupération — laquelle n'est ni relisible ni réémise (§6.5) — le seul état sans minuteur, ce que la justification du §3.2 condamne explicitement. Le délai est plus court, et non plus long, parce que l'utilisateur n'y travaille pas : il est debout devant une invite de confirmation, en train de transcrire une clé sur du papier. Dépasser cinq minutes n'y est pas un usage normal, c'est un écran laissé sans surveillance.
- **Que se passe-t-il à l'expiration, et que perd-on ?** Tout est détruit — le `UnlockedVault` en attente, la clé de coffre, la clé de récupération et les octets du fichier-clé — et la machine revient à `Aucun coffre`. **Rien n'est perdu, au sens propre et non au sens rassurant** : la création n'a jamais été confirmée, donc **aucun fichier coffre n'a jamais été écrit** (§5.2, `CreateVault`), aucune entrée n'existait, aucun keyslot n'a jamais touché le disque. L'utilisateur relance `CreateVault` et repart de zéro, avec un nouveau fichier-clé et une nouvelle clé de récupération. Le seul coût est de recommencer une saisie de mot de passe maître et une dérivation Argon2id d'environ 1,5 s.
- **Un déclencheur de suspension le détruit-il ?** Oui, comme tout autre déclencheur : voir la ligne dédiée du §3.2, qui traite dans cet état précis les déclencheurs automatiques et délibérés de la même façon, faute d'avoir quoi que ce soit à préserver sous une forme allégée avant confirmation. Un `Lock` fait exception et **n'est pas un déclencheur comme les autres ici** : son effet dépend de la classe qui l'émet (§3, §3.2, §5.2).
- **`RevealSecret` y réussit-il ?** Non. L'état requis de `RevealSecret` est Déverrouillé (§5.2) ; `Création en attente` en est distinct, et un coffre fraîchement construit n'a de toute façon encore aucune entrée à révéler. Comme pour tout autre message exigeant Déverrouillé, l'agent répond `VaultLocked` — préférer un message d'erreur générique de plus à une variante nommée pour un état qui n'est ni verrouillé ni déverrouillé au sens propre, plutôt que d'ajouter un nom d'erreur pour une distinction qu'aucun client n'a besoin d'observer.

**La « famille verrouillée », définie ici parce que les propriétés du §8.2 s'en servent.** Avec cinq états, il faut dire lesquels en font partie, faute de quoi P4 n'assure rien de précis :

> La **famille verrouillée** compte exactement **deux** membres : **Verrouillé** et **Verrouillé-session**. Ce sont les deux états atteints par un déclencheur de verrouillage (§3.2), et les deux seuls où aucune clé de coffre ne réside en mémoire sous une forme utilisable sans authentification fraîche.

`Aucun coffre` et `Création en attente` n'en sont **pas** membres, et il importe de dire pourquoi plutôt que de les y ranger par commodité : le premier ne porte aucun coffre du tout — il n'y a rien à y verrouiller ; le second porte au contraire une clé de coffre bel et bien résidente — l'y ranger ferait mentir la définition sur le seul point qui l'intéresse. Conséquence directe sur les propriétés : P4 (« tout déclencheur reçu en Déverrouillé mène dans la famille ») garde tout son mordant, puisque la famille ne compte que des états sans clé résidente ; et P3, qui porte sur la réponse observable et non sur le contenu de la mémoire, doit couvrir **tous les états autres que Déverrouillé** — c'est ainsi qu'elle est désormais formulée (§8.2).

**Verrouillé-session en J2a : une distinction de provenance, pas de contenu.** La clé de coffre est bel et bien détruite — il n'existe nulle part où la sceller tant que J2b n'existe pas. La distinction porte sur le *déclencheur* ayant mené à l'état, conservé pour que J2b sache dans quels cas proposer Hello seul. **Ne jamais faire semblant** que cet état offre une sortie allégée avant J2b : un drapeau qui ne changerait rien à la vérification serait pire que ne pas distinguer les deux états. La distinction est maintenue dès J2a parce que fusionner puis re-scinder obligerait à retoucher tous les appelants au moment de J2b, alors que distinguer maintenant ne coûte qu'une variante d'énumération.

Le point d'extension pour J2b est unique et localisé : le calcul de la sortie autorisée pour Verrouillé-session — aujourd'hui « identique à Verrouillé » — devient une consultation du blob scellé, avec repli automatique sur le comportement J2a si le blob est absent ou illisible, exactement la règle de repli déjà énoncée par le document liant pour la perte du secret de machine.

### 3.2 Routage des déclencheurs

Le document liant nomme l'état Verrouillé-session sans dire quels déclencheurs y mènent. La règle est : **les déclencheurs automatiques mènent au verrouillage de session, les déclencheurs délibérés au verrouillage complet.**

| Déclencheur | État cible | Nature |
|---|---|---|
| Inactivité (défaut 10 min) | **Verrouillé-session** | automatique |
| Verrouillage de la station de travail | **Verrouillé-session** | automatique |
| Mise en veille et veille prolongée | **Verrouillé-session** | automatique |
| Verrouillage manuel | **Verrouillé** | délibéré |
| Fermeture de session (logoff) | **Verrouillé** | délibéré |
| Redémarrage du processus agent | **Verrouillé** | par construction |
| **Inactivité en `Création en attente`** (défaut 300 s, seuil propre à cet état, §2.6) | **Aucun coffre**, avec destruction du `UnlockedVault` en attente | automatique |
| N'importe lequel des cinq autres déclencheurs ci-dessus — station, veille, verrouillage manuel, fermeture de session, redémarrage — ou une déconnexion du client, survenant en **Création en attente** | **Aucun coffre**, avec destruction du `UnlockedVault` en attente | automatique et délibéré confondus — rien à distinguer avant confirmation (§3.1) |
| **`Lock` reçu en `Création en attente`** | **Aucun coffre** avec destruction **si et seulement si** l'événement porte la classe `Terminal` (§3) ; **aucun effet** s'il porte `Renderer` ou `Browser` | dépend de la classe émettrice — seule ligne du tableau où c'est le cas (§5.2) |

**La ligne d'inactivité de `Création en attente` n'est pas la ligne d'inactivité ordinaire.** Les deux minuteurs sont distincts, avec deux seuils distincts, et ne coexistent jamais : le premier ne tourne qu'en Déverrouillé, le second qu'en Création en attente. Ils partagent en revanche le même contrôle périodique et la même horloge injectée (§3.5) — un seul mécanisme de temporisation, deux seuils lus selon l'état courant, jamais deux boucles concurrentes.

**Pourquoi `Lock` a sa propre ligne, alors qu'il figure déjà dans « verrouillage manuel ».** Dans tous les autres états, `Lock` *est* le déclencheur manuel et n'a besoin d'aucune distinction. Dans `Création en attente`, son effet dépend de la classe émettrice, pour la raison développée au §5.2 : la clé de récupération n'existe sous forme récupérable qu'à cet instant précis de la vie d'un coffre, et laisser la classe la moins privilégiée du système la faire disparaître par un seul message, sans confirmation ni geste, serait un déni de service irréversible. La règle est énoncée normativement au §5.2 ; elle est reprise ici, en T0''' et T0'''' du §3.3, et dans la ligne d'effacement du §3.6, pour que les quatre endroits qui la décrivent disent la même chose — la version précédente de ce document ne la portait qu'au §5.2, et les trois autres la donnaient inconditionnelle.

**Le cas `Création en attente` est par ailleurs délibérément traité à part de la colonne « automatique / délibéré ».** Ailleurs, cette distinction pilote le choix entre un verrouillage de session (réversible par un seul geste) et un verrouillage complet (qui redemande le mot de passe maître) — un compromis entre sécurité et ergonomie qui n'a de sens que pour un coffre déjà persistant. Avant confirmation, il n'existe rien à préserver sous une forme allégée : le coffre n'a jamais touché le disque, la clé de récupération et les octets du fichier-clé ont déjà été remis au client `Terminal` qui a lancé la création (§1, §5.2), et la seule alternative cohérente à la destruction complète serait de laisser une clé de coffre résidente au-delà du minuteur du §3.1 — exactement ce que le verrouillage automatique agressif du document liant §2 existe pour empêcher. Le coût est de devoir recommencer `CreateVault` depuis le début ; ce n'est jamais une perte de données, puisqu'il n'y en a encore aucune sur disque.

**Raisonnement.** Sur un portable, exiger le mot de passe maître après chaque fermeture de capot pousse l'utilisateur vers un mot de passe maître court : c'est une régression de sécurité réelle, atteinte par l'ergonomie. Le blob scellé étant sûr au repos, l'exigence du document liant §7.3 — la clé de coffre ne doit pas être en RAM au moment de la veille prolongée — est satisfaite sans verrouillage complet, puisque ce qui subsiste en mémoire au moment où la RAM est écrite sur disque est un texte chiffré que seule la présence physique de l'utilisateur peut desceller. La fermeture de session mène au verrouillage complet non pour une raison de sécurité différente, mais parce que le processus se termine : il n'y a plus de mémoire où faire survivre un blob.

**Option de configuration.** `always_full_lock` (§2.6) force le verrouillage complet sur tous les déclencheurs, pour les utilisateurs qui préfèrent une friction maximale. Aucun effet sur la sécurité — Verrouillé-session, si le scellement fonctionne comme conçu, n'est pas un affaiblissement — seulement sur le confort d'un profil particulièrement prudent.

### 3.3 Transitions

| # | De | Vers | Déclencheur | Testable en J2a |
|---|---|---|---|---|
| T0 | Aucun coffre | Création en attente | `CreateVault` | **Oui**, complet |
| T0' | Création en attente | Déverrouillé | `ConfirmVaultCreation` | **Oui**, complet |
| T0'' | Création en attente | Aucun coffre | Déconnexion du client, inactivité ≥ 300 s (seuil propre à cet état, §2.6), ou tout autre déclencheur de verrouillage (§3.2) | **Oui**, complet |
| T0''' | Création en attente | Aucun coffre | `Lock { classe }` — **uniquement** si `classe = Terminal` (§3, §3.2, §5.2) | **Oui**, complet |
| T0'''' | Création en attente | Création en attente | `Lock { classe }` avec `classe ∈ {Renderer, Browser}` — auto-boucle sans effet, aucun `StateChanged` émis (§5.2.1) | **Oui**, complet |
| T1 | Verrouillé | Déverrouillé | Mot de passe maître + fichier-clé | **Oui**, complet |
| T2 | Verrouillé | Déverrouillé | Mot de passe maître + Windows Hello | **Non** — Hello est J2b ; la partie `unlock` seule est exerçable en substituant le secret de machine |
| T3 | Déverrouillé | Verrouillé-session | Inactivité ≥ seuil | **Oui**, complet (`IdleSource` injectable) |
| T4 | Déverrouillé | Verrouillé-session | Verrouillage de la station | Réaction **oui**, production de l'événement **non** (J2b) |
| T5 | Déverrouillé | Verrouillé | Fermeture de session | Idem T4 |
| T6 | Déverrouillé | Verrouillé | Verrouillage manuel | **Oui** — le message interne suffit, l'icône est J2b |
| T7 | Déverrouillé | Verrouillé-session | Mise en veille / veille prolongée | Réaction et respect du budget **oui** ; enregistrement réel du callback **non** |
| T8 | Verrouillé | Verrouillé | Échec d'authentification | **Oui**, complet |
| T9 | Verrouillé-session | Déverrouillé | Windows Hello seul | **Non**, entièrement J2b |
| T9' | Verrouillé-session | Déverrouillé | Repli J2a, identique à T1/T2 | **Oui** |
| T10 | Déverrouillé | Déverrouillé | Révélation d'un secret | **Oui**, complet |
| T11 | tout état | Verrouillé | Redémarrage du processus | **Oui** — trivial, mais il doit figurer : il n'existe aucun chemin de démarrage restaurant un état déverrouillé |

### 3.4 Le budget de deux secondes à la suspension

Depuis Vista, l'application dispose de **deux secondes fixes, non configurables**, entre la notification de suspension et la suspension effective — réduction délibérée par rapport aux vingt secondes antérieures, pour empêcher une application de retarder une mise en veille voulue. **Ceci reste une hypothèse documentée, jamais mesurée par ce projet** : la source est la documentation Microsoft de gestion de l'alimentation, pas une observation sur une machine à nous. Le repli si elle s'avère fausse, et la sonde qui doit trancher, sont désormais en `docs/j2b-spec.md` §14.8 — cette section continue d'en tirer une contrainte de conception, mais celle-ci n'est plus affirmée comme un fait acquis sans source ni vérification. Doivent y tenir, dans l'ordre et rien de plus : recevoir l'événement ; transiter ; sceller la clé si J2b est présent (§4.1 de `docs/j2b-spec.md`) ; détruire le `UnlockedVault` ; effacer le presse-papiers si l'agent y a déposé un secret ; annuler proprement les requêtes en vol.

**Les deux premières étapes de sécurité sont un couple indissociable, et aucun réordonnancement ne peut les séparer.** Sceller **puis** détruire n'est pas un ordre de préférence : sceller après destruction est impossible — la clé n'existe plus — et détruire sans sceller n'est pas une variante plus rapide de la même chose, c'est un **verrouillage complet** qui supprime `Verrouillé-session` pour ce cycle et rouvre la régression ergonomique nommée par `docs/j2b-spec.md` §14.1. Toute réécriture de cet ordre — y compris le repli du §14.8 si le budget mesuré s'avère inférieur à deux secondes — doit donc traiter « sceller, puis détruire » comme un seul bloc déplaçable, jamais comme deux étapes réordonnançables l'une par rapport à l'autre. Ce qui reste librement réordonnançable est le reste : presse-papiers et annulation des requêtes en vol.

**Aucune écriture disque dans cette liste** — le fichier était déjà à jour, il n'y a rien à sauvegarder à la fermeture d'une session déverrouillée.

Le risque réel n'est pas que ces étapes soient lentes — ce sont des opérations mémoire de complexité bornée — mais qu'elles **ne démarrent pas du tout** : callback jamais invoqué, ou thread bloqué ailleurs par un verrou tenu par une écriture disque en cours. **Conséquence de conception directe : le gestionnaire de suspension n'attend jamais un verrou détenu par une opération d'entrée-sortie.** La transition doit pouvoir s'exécuter même si une écriture de coffre est en cours, au pire en signalant son annulation, jamais en attendant sa fin.

**Comment on saurait que ça a échoué : on ne le saurait pas en temps réel.** Il n'y a rien à observer entre le retour du callback et la reprise de la machine. Deux détections *a posteriori*, à concevoir dès J2a : un drapeau écrit en tout début de traitement et effacé à la toute fin, dont la présence au redémarrage suivant signale que le traitement n'a pas fini — preuve indirecte, jamais définitive ; et un test mesurant le temps entre l'injection de l'événement et la fin de la transition, qui ne teste pas le budget réel mais donne une marge chiffrée et un signal de régression. Aucun des deux ne prouve l'exécution complète avant coupure réelle.

### 3.5 Le minuteur d'inactivité

`GetLastInputInfo` mesure la dernière entrée clavier ou souris **à l'échelle de la session Windows entière**, pas du processus appelant. Le coffre reste donc déverrouillé tant que l'utilisateur interagit avec n'importe quelle application. C'est le comportement voulu et le seul possible : un gestionnaire qui ne resterait déverrouillé que pendant qu'on interagit avec lui serait inutilisable pour l'autofill silencieux, cas d'usage central. Corollaire assumé : dix minutes passées à regarder une vidéo sans toucher au clavier sont indistinguables de dix minutes d'absence — le seuil est un compromis, pas une mesure d'attention.

**Un piège d'échelle, à dire une seule fois ici plutôt que de le redécouvrir en implémentant.** `LASTINPUTINFO.dwTime`, que renvoie `GetLastInputInfo`, est un tick **32 bits** — la même échelle que `GetTickCount()`, pas celle de `GetTickCount64()` que fournit l'abstraction `Clock` du §1.2. Un compteur 32 bits revient à zéro environ toutes les cinquante jours (2³² millisecondes). Calculer une durée d'inactivité en soustrayant ce tick d'un `Clock::now_ms()` 64 bits produirait, après le premier retour à zéro suivant un démarrage de session, une différence absurde plutôt qu'une erreur visible. Le calcul doit donc différencier `dwTime` contre un « maintenant » pris à la **même échelle 32 bits** — `GetTickCount()`, ou les 32 bits de poids faible de `GetTickCount64()`, numériquement identiques — puis traiter la soustraction comme un entier non signé enveloppant (`wrapping_sub`) : correct même à travers un unique passage par zéro, tant que l'intervalle mesuré (quelques dizaines de secondes, §3.5) reste très inférieur à la période de retour à zéro elle-même.

L'API est un instantané, pas un flux : un **contrôle périodique** (15 à 30 s) l'interroge, **replanifié à chaque exécution à partir de l'horloge injectée**, jamais laissé courir sur un minuteur unique posé au démarrage — pour qu'une divergence entre l'horloge de minuterie et l'horloge murale soit rattrapée au contrôle suivant plutôt que de s'accumuler. Coût assumé : une latence de détection égale à la période, acceptable pour un seuil réglé en minutes, inacceptable si un futur besoin exigeait la seconde près.

**Ce même contrôle sert les deux seuils, sans second minuteur.** Le seuil comparé dépend de l'état courant : `idle_timeout_secs` en Déverrouillé, `pending_creation_timeout_secs` en Création en attente (§2.6, §3.1), aucun ailleurs. C'est une lecture de plus dans une boucle qui existe déjà, jamais une seconde boucle : deux minuteurs concurrents introduiraient exactement la classe de divergence que ce paragraphe existe pour empêcher. La latence de détection ci-dessus s'applique donc identiquement aux deux seuils, ce qui est sans conséquence pour un délai de 300 s.

Le saut d'horloge au réveil n'affecte **aucune transition de sécurité réelle** : la suspension (T7) a déjà verrouillé avant la mise en veille, donc au réveil l'agent est déjà verrouillé et la question « depuis combien de temps l'utilisateur est-il inactif » ne se pose plus.

### 3.6 Effacement au verrouillage

Ce que le noyau efface déjà en étant détruit — index déchiffré, corps en clair, clé — est acquis. Ce que J2a ajoute :

| Élément | Effacement | Garanti ? |
|---|---|---|
| `UnlockedVault` | `drop` explicite au moment de la transition, pas une sortie de portée différée : un `Option` remplacé par `None` au bon instant | Garanti pour ce que `Zeroize` couvre ; **meilleur effort** pour les copies résiduelles laissées par les déplacements et réallocations |
| `UnlockedVault` en attente de confirmation (état Création en attente) | Détruit par les transitions T0'' et T0''' (§3.3) exactement de la même façon que la ligne précédente — même `Option`, même remplacement par `None` — qu'elles soient atteintes par une déconnexion, par l'expiration du minuteur propre à cet état (§3.1), par un déclencheur de verrouillage (§3.2), ou par un `Lock` **de classe `Terminal`**. Un `Lock` de classe `Renderer` ou `Browser` n'efface rien (T0'''', §3.3, §5.2) : c'est une auto-boucle sans effet, et le tenir pour destructeur ici contredirait la seule règle qui protège la clé de récupération pendant sa seule fenêtre d'existence | Identique à la ligne précédente : garanti pour `Zeroize`, meilleur effort au-delà |
| Réponses `RevealSecret` décodées mais pas encore écrites sur le pipe | Le message en construction est lui-même d'un type effaçable, jamais un `Vec<u8>` brut promu pour la sérialisation | Meilleur effort — dépend de la discipline de typage jusqu'au bout de l'encodage CBOR, qui travaille sur des tampons intermédiaires que l'agent ne maîtrise pas entièrement |
| Requêtes sensibles en attente dans la file | Rejetées avec `VaultLocked` dès la transition, jamais traitées après coup contre l'état verrouillé | Garanti — vérification d'état avant traitement, pas une question d'effacement |
| Presse-papiers | Effacement immédiat plutôt qu'à l'expiration normale, après vérification du numéro de séquence (J2b, §9 de `docs/j2b-spec.md`) | Meilleur effort par nature |
| Compteur d'échecs | **N'est pas effacé** — il doit survivre au verrouillage et au redémarrage | s.o. |
| Déclencheur ayant mené à Verrouillé-session | Conservé en mémoire, non secret | s.o. |

**Rien de cette liste ne constitue une garantie d'absence totale de copie résiduelle.** La vraie défense, comme le dit déjà le document liant §4.7, est le confinement dans un processus unique et le déchiffrement à la demande. La machine à états ne doit jamais être présentée, y compris en interne, comme garantissant l'absence de secret en mémoire après verrouillage ; elle garantit que le chemin normal ne conserve rien plus longtemps que nécessaire.

**Ce qui l'empêche structurellement de mal se comporter.** `reveal()` n'existe pas sur `LockedVault` : le serveur détient une valeur d'un type somme dont la branche verrouillée ne peut pas appeler une méthode absente de ce type — une erreur de compilation, pas un bug d'exécution. Le passage à l'état verrouillé **remplace** la valeur portant le `UnlockedVault` plutôt que d'en garder une référence à côté. Point à vérifier explicitement au plan : que rien côté agent ne clone jamais la clé hors de la structure d'état.

### 3.7 Tentatives échouées

Trois contraintes non négociables du document liant §8 : temporisation exponentielle, état persisté, **aucun blocage permanent**.

Délai `d(n) = min(base × 2^(n-1), plafond)`, `n` étant le nombre d'échecs consécutifs depuis le dernier succès. Le plafond existe précisément parce qu'un blocage permanent est exclu : sans lui, une progression non bornée *devient* un blocage de fait après quelques dizaines de tentatives. Le compteur revient à zéro sur un déverrouillage réussi. Base et plafond ne sont pas fixés par cette spécification (§10).

Le délai est appliqué **avant** toute dérivation Argon2id, jamais après un calcul inutile : sans cela, le coût même de la temporisation serait partiellement annulé par le travail CPU déjà consenti à chaque essai.

**Ce que gagne un attaquant capable de supprimer `state.toml` : exactement le retour à zéro du compteur, rien de plus.** C'est une conséquence acceptée. Un attaquant disposant d'un accès en écriture au répertoire du coffre a déjà, dans le modèle de menace P2, un accès équivalent ou supérieur à ce que ce compteur limitait. Cette temporisation défend contre l'automatisation d'essais *via le canal légitime* ; elle ne prétend pas défendre contre un accès disque direct, où c'est Argon2id — et non ce compteur — qui est la vraie défense.

---

## 4. Le serveur de pipe

### 4.1 Création

Named pipe `\\.\pipe\sidvault-<SID utilisateur>`, ACL restreinte au SID de l'utilisateur courant, résolu à l'exécution et jamais codé en dur. Il n'existe pas d'API sûre de haut niveau pour poser une ACL personnalisée sur un pipe : le passage par un descripteur de sécurité brut est un bloc `unsafe` assumé et documenté, isolé en un seul point du code. Le niveau d'usurpation (`security_qos_flags`) est fixé explicitement à une valeur restrictive plutôt que laissé au défaut.

Une tâche asynchrone par connexion, une nouvelle instance de pipe créée dès qu'une connexion est acceptée. L'agent sert ses clients de façon concurrente : le proxy ne doit jamais attendre la fin d'une interaction dans l'interface (§5.3 du document liant).

### 4.2 Vérification du binaire client

À la connexion : PID du client, puis `OpenProcess` **immédiatement**, et toutes les vérifications ultérieures passent par ce même `HANDLE` conservé ouvert pendant toute la durée de la connexion, jamais par une nouvelle résolution par PID. Un PID est recyclable ; un `HANDLE` pointant vers un processus terminé devient un objet inerte, jamais un processus différent. Il subsiste une fenêtre résiduelle, de l'ordre de quelques appels système, entre l'acceptation de la connexion et l'ouverture du handle : elle est signalée, non fermée.

**Le chemin est canonisé avant comparaison, jamais comparé par préfixe de chaîne.** Le chemin renvoyé par `QueryFullProcessImageNameW` peut traverser une jonction NTFS ou un lien symbolique pointant hors de la racine attendue vers un emplacement inscriptible par l'utilisateur. `GetFinalPathNameByHandleW` résout ces indirections vers leur cible réelle avant la comparaison de préfixe. Sans cette canonisation, la garantie du mécanisme reposerait sur une hypothèse implicite — qu'aucun chemin inscriptible ne peut jamais apparaître sous une apparence `%ProgramFiles%\SidVault\...` — que l'agent ne contrôle pas et ne peut pas supposer. Coût : un appel Win32 de plus par connexion.

Puis empreinte SHA-256 du binaire, comparée au manifeste (§4.2.1). Coût total : quelques appels système et un hachage de quelques mégaoctets, payé une fois **par connexion**, pas par message — le proxy et l'interface établissent une connexion par lancement de processus.

**Un échec d'empreinte sur un chemin correct n'est pas nécessairement une attaque** : c'est le symptôme normal d'une mise à jour manuelle du client pendant que l'agent tourne. Le message distingue « empreinte inattendue, le client a peut-être été mis à jour, relancez-le » d'un rejet sec.

### 4.2.1 Le manifeste d'empreintes, et le manifeste de développement de J2a

**Le problème que cette section existe pour résoudre.** Le document liant §5.2 fait comparer l'empreinte du client au « manifeste écrit à l'installation ». Or l'installeur est J5. Pris à la lettre en J2a, l'agent n'a aucun manifeste à consulter et **rejette donc tous ses clients, y compris son propre CLI** — et le critère de fin du §9, qui exige à la fois qu'un vrai client se connecte *et* qu'un imposteur soit rejeté, devient inatteignable, les deux binaires vivant en intégration continue hors de `%ProgramFiles%`. Le mécanisme n'est pas en cause ; c'est son unique source d'alimentation qui n'existe pas encore.

**Décision : J2a génère un manifeste de développement au démarrage de l'agent.** Deux modes, un seul format, un seul chemin de vérification.

| | **Mode installé** (à partir de J5) | **Mode développement** (J2a, J2b) |
|---|---|---|
| Racine de confiance | `%ProgramFiles%\SidVault\` | le répertoire de l'exécutable de l'agent, canonisé |
| Origine du manifeste | Écrit par l'installeur, qui tourne élevé une fois | **Généré par l'agent à chaque démarrage**, par balayage de sa propre racine |
| Choix du mode | Présence d'un manifeste dans la racine installée **et** agent lui-même situé sous cette racine | Tout autre cas |
| Ce qui protège le manifeste | Les ACL de `%ProgramFiles%` : inscriptible par les seuls administrateurs | **Rien** — voir la limite ci-dessous |

**Format.** Un fichier TOML nommé `clients.manifest.toml`, dans la racine de confiance, à côté des binaires qu'il décrit. Une entrée par binaire client, portant trois champs et rien d'autre : le nom de fichier attendu (sans chemin — la racine est implicite et n'est jamais lue depuis le fichier), l'empreinte `SHA-256` en hexadécimal minuscule, et la **classe de confiance** au sens du §4.3, valeur d'énumération fermée parmi `terminal`, `renderer`, `browser`. Le format est le même dans les deux modes, pour qu'il n'existe qu'un seul analyseur et un seul chemin de décision : ce que J5 remplace est le *producteur* du fichier, jamais son interprétation.

**Comment une empreinte devient une classe.** La table est une correspondance directe empreinte → classe, et c'est la seule source de la classe. Aucun repli : une empreinte absente de la table est un rejet, jamais une classe par défaut, jamais une classe déduite du nom de fichier — le nom sert à cadrer la recherche, l'empreinte seule décide. Deux entrées portant la même empreinte et des classes différentes rendent le manifeste invalide et l'agent refuse de démarrer plutôt que d'en choisir une : c'est une contradiction dans le seul document qui fonde ses décisions d'autorisation, pas une ambiguïté à trancher silencieusement.

**Génération en mode développement.** Au démarrage, l'agent énumère les fichiers `.exe` de son propre répertoire canonisé, en calcule les empreintes, et associe à chacun une classe **par un nom de binaire connu et codé en dur dans l'agent** :

| Nom de fichier attendu | Classe attribuée | Existe aussi en mode installé ? |
|---|---|---|
| `sidvault.exe` | `terminal` | oui |
| `sidvault-ui.exe` | `renderer` | oui |
| `sidvault-proxy.exe` | `browser` | oui |
| `sidvault-testclient.exe` | `terminal` | **non — jamais** |

**`sidvault-testclient.exe` n'existe qu'en mode développement, et cette phrase est normative.** C'est le client de test du §9.1, sans lequel le critère de fin du §9.2 est inatteignable : le scénario de bout en bout exige un client `Terminal` réel qui reçoive son mot de passe maître du cas de test, et un binaire qui ne peut pas se voir attribuer de classe ne se connecte pas. La correspondance ci-dessus est donc ce qui rend ce critère atteignable — mais **cette entrée n'apparaît jamais dans un manifeste écrit par l'installeur de J5** : le client de test n'est pas livré, n'est jamais installé, et n'a rien à faire dans une racine de confiance de production (§9.1). Le mode installé n'a pas de « quatrième client » à connaître ; il en a trois, comme avant.

Tout autre nom est ignoré : un binaire inconnu déposé dans le répertoire n'obtient pas de classe et ne se connectera pas.

**Ce que contient réellement le répertoire retenu, et pourquoi refuser une classe suffit.** En mode développement, le répertoire de l'exécutable de l'agent est le répertoire de sortie de cargo — `target\debug\` ou `target\release\`. Ce répertoire ne contient pas que les quatre binaires ci-dessus : cargo y dépose aussi les exécutables de test à nom suffixé d'un hachage (`sidvault_core-3f2a91c4e0b7d5a8.exe` et semblables), les binaires d'exemples et de bancs d'essai, et divers artefacts de compilation, dont la liste et les noms changent d'une compilation à l'autre. L'énumération ci-dessus les rencontre donc **à chaque démarrage**, en nombre variable. Le comportement est celui déjà énoncé, et il ne change pas : **un nom non reconnu ne reçoit aucune classe**, son empreinte n'entre pas dans le manifeste en mémoire, et une connexion venant de lui est refusée à l'acceptation, avant tout message.

C'est sûr, et pour une raison précise plutôt que par confiance : **la classe est la seule chose qui autorise quoi que ce soit** (§4.3), il n'existe **aucune classe par défaut** et aucun repli, et le refus est donc l'état de départ, pas une exception. Un binaire de test compilé par cargo à côté de l'agent n'obtient rien du tout ; il n'obtient pas non plus la classe la plus restreinte, qui pourrait encore lister des entrées ou demander un code TOTP. C'est aussi la raison pour laquelle la correspondance se fait par nom **exactement égal** et jamais par préfixe : un préfixe `sidvault-` classerait `sidvault_core-3f2a91c4e0b7d5a8.exe` — ou n'importe quel exécutable de test futur — parmi les clients de confiance, ce qui donnerait une classe à un binaire dont personne n'a décidé qu'il devait en avoir une. La correspondance est une égalité de chaîne sur le nom de fichier, sans casse variable et sans motif.

**Ce que cela ne prétend pas être.** Refuser une classe à un nom inconnu est une garantie de **cohérence**, pas une défense : le paragraphe suivant énonce sans détour pourquoi, en mode développement, un attaquant capable d'écrire dans ce répertoire contourne tout ceci en nommant simplement son binaire `sidvault.exe`. Le manifeste ainsi construit **reste en mémoire** et n'est jamais écrit sur disque : l'écrire créerait un artefact que l'agent relirait au démarrage suivant et qui survivrait à sa propre disparition, exactement le genre d'état résiduel que le §2.7 refuse par ailleurs. Il est reconstruit à chaque démarrage, ce qui rend un client recompilé utilisable par un simple redémarrage de l'agent — le même geste que celui que le §5.4 exige déjà après une mise à jour de client.

**Journalisation obligatoire, et pas en petits caractères.** À **chaque** démarrage en mode développement, l'agent journalise en tête de journal, au niveau d'alerte le plus visible qu'il possède, qu'il ne tourne **pas** contre un manifeste installé, en nommant la racine qu'il a retenue et le nombre de binaires qu'il y a acceptés. Ce n'est pas une trace de mise au point : c'est la seule chose qui distingue, pour qui lit un journal, un agent protégé d'un agent qui ne l'est pas. `Status` porte également l'indication du mode, afin qu'un client puisse la relayer plutôt que de laisser croire à une protection qu'il n'a pas.

**Ce à quoi la garantie se réduit en mode développement, écrit ici et non en note de bas de page.** En mode installé, la garantie est celle du document liant : `%ProgramFiles%` n'étant inscriptible que par un administrateur, un malware de niveau utilisateur ne peut ni y déposer un faux client, ni altérer le manifeste. **En mode développement, cette garantie n'existe pas.** Le répertoire de l'agent est, en développement comme en intégration continue, inscriptible par le compte qui exécute l'agent : **tout ce que l'utilisateur peut écrire à côté de l'agent est de facto de confiance**, pourvu que le nom du fichier soit l'un des quatre noms connus de la table ci-dessus — les trois clients du produit, plus le client de test. Un attaquant de niveau utilisateur qui dépose un `sidvault.exe` de son cru dans ce répertoire obtient la classe `Terminal`, c'est-à-dire tout. La vérification d'empreinte ne défend alors plus contre un attaquant : elle ne fait que garantir la cohérence entre les binaires présents et les connexions acceptées.

**Pourquoi c'est néanmoins acceptable, et strictement pour cette raison.** En J2a il n'existe aucun produit installé à protéger : pas d'installeur, pas de coffre d'utilisateur réel, pas de machine de production — seulement un arbre de compilation et un exécuteur d'intégration continue, où un attaquant capable d'écrire à côté de l'agent peut de toute façon remplacer l'agent lui-même, ce qu'aucun manifeste n'arrêterait. Le mode développement ne dégrade donc pas une défense existante ; il évite d'exiger une défense dont l'unique fondation n'a pas encore été construite. **Cette acceptabilité disparaît au moment exact où un utilisateur réel installe SidVault**, et c'est pourquoi J5 ne « peut » pas remplacer ce mécanisme : il le doit, et le mode développement doit alors devenir inatteignable depuis une installation, non simplement improbable.

**Ce que J5 remplace, et ce qu'il ne remplace pas.** J5 fournit le producteur du manifeste (l'installeur élevé) et la racine protégée. Il ne modifie ni le format, ni la correspondance empreinte → classe, ni le code de vérification du §4.2 — c'est tout l'intérêt d'avoir un seul format dès maintenant. Le point à ne pas manquer en J5 est le choix du mode : dès qu'un manifeste installé existe, il doit prévaloir, et un agent situé hors de la racine installée ne doit jamais pouvoir se substituer à lui pour un coffre de production.

### 4.3 Trois classes de confiance, définies par capacité

La classe de chaque connexion est connue de l'agent de façon non falsifiable dès l'acceptation, par le manifeste et la vérification d'empreinte ci-dessus (§4.2). Elle n'est **jamais** auto-déclarée par le client : aucun champ du protocole ne la porte, et aucun message ne peut la modifier.

Le critère de séparation est celui du document liant §5.2 point 3, repris ici mot pour mot parce qu'il est la seule chose à retenir de cette section :

> **La classe de confiance d'un client est déterminée par le fait qu'il linke ou non un moteur de rendu web, et par l'endroit d'où proviennent ses requêtes — jamais par le fait qu'il s'exécute ou non sur la même machine.**

| Classe | Définition | Membre actuel |
|---|---|---|
| **`Terminal`** | Ne linke aucun moteur de rendu web, et ne s'exécute que sur invocation délibérée de l'utilisateur | `sidvault` (CLI) ; `sidvault-testclient` (client de test du §9.1, **mode développement seulement**, §4.2.1) |
| **`Renderer`** | Linke un moteur de rendu web | `sidvault-ui` (Tauri / WebView2) |
| **`Browser`** | Provient d'une page web, par le proxy | `sidvault-proxy` |

- **`Terminal`** peut envoyer `Unlock`, `CreateVault`, `ConfirmVaultCreation`, `AddKeyslot`, `RemoveKeyslot`, `ChangeMasterPassword`, `RenewRecoveryKey` — c'est-à-dire tous les messages qui portent le mot de passe maître, les octets du fichier-clé ou la clé de récupération, dans un sens ou dans l'autre.
- **`Renderer`** ne peut **jamais** envoyer ni recevoir ces trois secrets, quel que soit le message. Elle reçoit `ClientNotAllowed` pour les sept messages ci-dessus. Pour faire déverrouiller le coffre, elle envoie `RequestUnlockWindow` (§5.2), qui ne porte aucun secret dans aucun sens : l'agent fait apparaître sa propre fenêtre native, où la saisie a lieu hors de tout moteur de rendu web. Sur le reste — lister, révéler un mot de passe ou une note, créer et modifier des entrées, supprimer, demander la graine TOTP, copier dans le presse-papiers — elle est traitée comme `Terminal`.
- **`Browser`** est la classe la plus restreinte, et ses règles sont inchangées : refus des sept messages ci-dessus, refus structurel de la graine TOTP quel qu'en soit le prétexte (§5.2), refus de tout export, origine obligatoire et réduite à des faits bruts sans domaine enregistrable pré-calculé. Elle peut envoyer `RequestUnlockWindow` comme `Renderer`.

Pour les sept messages réservés à `Terminal`, le refus est prononcé **avant même le décodage des champs propres au message** — au même niveau que le contrôle d'empreinte, pas une politique qu'un client pourrait espérer contourner en mentant sur lui-même.

**Pourquoi l'axe a changé, et ce que l'ancien axe laissait passer.** La rédaction précédente de cette section groupait `CLI` et `UI` en un « palier local » opposé à un « palier navigateur », c'est-à-dire qu'elle classait par **lieu d'exécution**. Elle autorisait donc `CreateVault` — qui renvoie une fois, et une seule, le fichier-clé et la clé de récupération (§5.2) — à un client Tauri, donc à WebView2. La clé de récupération ouvre le coffre **à elle seule**, sans mot de passe maître ni fichier-clé (`docs/design.md` §4.2) ; construit tel qu'écrit, un secret de 256 bits suffisant à ouvrir tout le coffre atterrissait dans un moteur de rendu web, ce que `docs/design.md` §7.1 interdit et que `docs/j2b-spec.md` §8.1 aggrave en rappelant que ce secret est *plus* sensible que le mot de passe maître. Le document liant a été amendé en conséquence (§5.2 point 3, §7.1, §11). L'axe correct est la capacité : un terminal masqué dans un processus qui ne linke aucun moteur web et transmet directement à l'agent est conforme ; une fenêtre WebView2 ne l'est pas, qu'elle tourne ou non sur la même machine.

### 4.4 Concurrence

Un seul acteur possède l'état mutable (état de verrouillage + coffre éventuel). Toute mutation transite par cet acteur, en FIFO, ce qui exclut par construction toute écriture déchirée : il ne peut jamais y avoir deux sérialisations concurrentes du même fichier. La seconde mutation à atteindre l'acteur s'applique à l'état réellement courant, jamais à une copie périmée.

**Argon2id ne tourne jamais dans la section critique de l'acteur.** Le travail réellement long n'est ni la lecture ni l'écriture du fichier, mais la dérivation calibrée à ~1,5 s, invoquée par `Unlock`, `CreateVault`, `AddKeyslot` et `ChangeMasterPassword`. L'exécuter dans la section critique bloquerait toute lecture pendant 1,5 s à chaque déverrouillage — exactement ce que le document liant interdit. La dérivation s'exécute sur un pool de threads dédié ; seule l'application du résultat, de l'ordre de la milliseconde, passe par l'acteur.

**Pas de contrôle de concurrence optimiste au niveau d'une entrée** (pas d'etag sur `UpdateEntry`) : `upsert` remplace déjà inconditionnellement par identifiant, et deux modifications concurrentes de la même entrée depuis deux surfaces dans la même seconde sont un scénario réel mais rare pour un outil personnel mono-utilisateur, dont la pire conséquence est qu'une modification en écrase une autre, sans corruption. L'ajouter plus tard — un champ `expected_updated_at` optionnel vérifié avant application — est additif. À distinguer soigneusement du contrôle optimiste **au niveau du fichier** du §2.4, qui lui est retenu et couvre une défaillance d'une autre nature.

---

## 5. Le protocole `sidvault-proto`

`sidvault-proto` ne dépend jamais de `sidvault-core` : il définit ses propres enveloppes de secrets, plus sommaires, puisqu'un client ne fait aucune cryptographie dessus — il les reçoit, les affiche ou les retransmet, jamais ne les manipule bit à bit. Ces enveloppes n'affichent jamais leur contenu dans un `Debug` et s'effacent à la destruction.

### 5.1 Trame

```
[ u32 LE : N, longueur en octets de tout ce qui suit ]
[ u64 LE : identifiant de corrélation ]
[ (N - 8) octets : corps CBOR ]
```

L'identifiant de corrélation est **en dehors** du blob CBOR, dans les deux sens : si le corps est invalide, l'identifiant reste lisible et l'agent peut répondre une dernière fois à la bonne requête avant de couper, plutôt que de couper à l'aveugle. Le placer à l'intérieur économiserait quelques octets et rendrait ce diagnostic impossible exactement quand on en a le plus besoin.

**Longueur minimale de `N` : 8 octets.** Puisque l'identifiant de corrélation vit hors du corps CBOR mais **dans** ce que `N` compte, aucune trame valide ne peut annoncer moins de 8 — c'est la seule place qu'exige l'identifiant, un corps vide restant représentable au-delà. Toute valeur de `N` strictement inférieure à 8 est une longueur hors bornes au sens du point 1 ci-dessous : il serait impossible d'y lire ne serait-ce que l'identifiant, donc impossible de répondre corrélé à quoi que ce soit — fermeture immédiate, sans réponse, exactement comme pour toute autre longueur hors bornes.

**La valeur `0` de l'identifiant de corrélation est réservée à l'événement non sollicité (§5.2).** Un client ne doit jamais l'utiliser comme identifiant d'une de ses propres requêtes ; une trame entrante portant `0` est toujours un événement, jamais la réponse à une requête en vol.

CBOR plutôt que JSON pour la raison déjà donnée par le document liant §5.3 : les secrets binaires n'ont pas à transiter en Base64 et un parseur binaire strict offre une surface d'attaque moindre qu'un parseur tolérant.

**Taille maximale de trame : 64 Mio**, égale au plafond déjà retenu pour l'index chiffré complet d'un coffre. **Réserve honnête :** l'encodage CBOR d'une structure répète le nom de chaque champ par enregistrement ; une réponse `ListEntries` sur un coffre poussé à sa limite pathologique de 100 000 entrées pourrait dépasser cette marge alors que le fichier chiffré resterait en dessous. Aucun coffre personnel réel n'approche ce volume ; le remède serait une pagination par curseur, un ajout additif, non nécessaire pour J2a.

**Trame malformée : la connexion ne survit jamais à une violation de transport, mais survit à toute erreur métier.**

1. Longueur hors bornes : fermeture immédiate, sans réponse — on ne se fie pas à une longueur contrôlée par l'attaquant pour décider combien lire.
2. Corps qui ne se décode pas en requête valide : une réponse `MalformedFrame` corrélée, puis fermeture.
3. Identifiant de corrélation déjà en vol réutilisé, ou plafond de requêtes en vol dépassé (proposé : 64) : même traitement — l'ambiguïté qui en résulterait pour le client est elle-même une violation de transport.
4. **Ce qui n'est jamais une trame malformée :** une requête bien formée dont le contenu échoue en métier — identifiant inconnu, mauvais mot de passe, révocation qui rendrait le coffre inouvrable. Ces cas répondent une erreur normale et **la connexion reste ouverte**.

### 5.2 Catalogue

Ce catalogue déclare **vingt-et-une requêtes** — comptées message par message dans le tableau ci-dessous, un `/` séparant plusieurs messages regroupés sur une même ligne — **vingt-et-une erreurs distinctes** — chaque nom apparaissant au moins une fois dans une colonne « Erreurs principales », ou dans le corps du §5.1 (`MalformedFrame`) ou du §5.3, compté une seule fois — et **un événement** (§5.2.1). **Le nombre de réponses n'est délibérément pas fixé ici** : leur forme exacte, comme leur nombre exact, appartient au plan d'implémentation — une réponse par requête dans le cas général, mais rien n'impose cette correspondance, et l'affirmer sans un tableau qui l'énumère reproduirait exactement le défaut que cette révision corrige. Ce qui est normatif est le tableau d'autorisation ci-dessous, pas un compte de types. Les classes sont celles du §4.3.

| Message | Clients autorisés | État requis | Erreurs principales |
|---|---|---|---|
| `Hello` | tous, en premier message | tout | `ProtocolVersionMismatch` |
| `Status` | tous | tout | — |
| `Lock` | tous | tout (idempotent ; **en Création en attente, destructeur depuis `Terminal` seulement, sans effet depuis `Renderer`/`Browser`** — §3, §3.2, §3.3 T0'''/T0'''', §3.6, et « décisions structurantes » ci-dessous) | — |
| `RequestUnlockWindow` | tous | Verrouillé / Verrouillé-session | `NotYetSupported` en J2a (§5 de `docs/j2b-spec.md`) |
| `Unlock` | **`Terminal`** | Verrouillé / Verrouillé-session | `ClientNotAllowed`, `InvalidCredentials`, `RateLimited`, `NoVault` |
| `CreateVault` | **`Terminal`** | Aucun coffre | `ClientNotAllowed`, `VaultAlreadyExists` |
| `ConfirmVaultCreation` | **`Terminal`** | Création en attente | `ClientNotAllowed`, `NoPendingVault`, `WriteConflict` |
| `ListEntries` | tous | Déverrouillé | `VaultLocked` |
| `ListKeyslots` | tous | Déverrouillé | `VaultLocked` |
| `RevealSecret` | `Terminal`, `Renderer` (graine TOTP : idem, jamais `Browser`) | Déverrouillé | `EntryNotFound`, `ClientNotAllowed`, `OriginNotAuthorized`, `VaultLocked` |
| `TotpCode` | tous | Déverrouillé | `EntryNotFound`, `OriginNotAuthorized`, `VaultLocked` |
| `CopyToClipboard` | `Terminal`, `Renderer` | Déverrouillé | `ClientNotAllowed`, `VaultLocked`, `NotYetSupported` en J2a (§9 de `docs/j2b-spec.md`) |
| `GeneratePassword` / `GeneratePassphrase` | tous | tout | `InvalidGeneratorParams` |
| `CreateEntry` / `UpdateEntry` | tous | Déverrouillé | `EntryNotFound`, `VaultLocked`, `WriteConflict` |
| `DeleteEntry` | `Terminal`, `Renderer` | Déverrouillé | `EntryNotFound`, `ClientNotAllowed`, `VaultLocked`, `WriteConflict` |
| `AddKeyslot` / `RemoveKeyslot` / `ChangeMasterPassword` | **`Terminal`** | Déverrouillé | `ClientNotAllowed`, `DuplicateKeyslotKind`, `WouldStrandVault`, `NoSuchKeyslot`, `TooManyKeyslots`, `NotYetSupported`, `VaultLocked`, `WriteConflict` |
| `RenewRecoveryKey` | **`Terminal`** | Déverrouillé | `ClientNotAllowed`, `VaultLocked`, `NotYetSupported` |

**`ListKeyslots` et `RenewRecoveryKey` comblent un troisième angle mort découvert en reconciliant ce tableau avec le reste du texte.** Le CLI expose déjà `keyslot list` (§6.2), et §7 dit depuis toujours que « le renouvellement de la clé de récupération... le message existe et répond `NotYetSupported` » — deux messages que le catalogue promettait sans jamais les y faire figurer. Ils ne changent rien à la classification : `ListKeyslots` ne renvoie que des métadonnées de keyslot (type, `label_id` — jamais `wrapped`), aussi anodines que celles de `ListEntries`, donc ouvertes à `tous` ; `RenewRecoveryKey` est réservé à `Terminal` par anticipation, pour la même raison que `CreateVault` — le jour où `sidvault-core` le supportera, sa réponse portera une nouvelle clé de récupération (§10 point 6), et il vaut mieux que la réservation existe avant ce jour que le lendemain de la première fuite.

**Lecture du tableau, pour qu'il ne soit pas relu de travers.** Les **cinq** lignes en gras — qui portent à elles seules **sept messages**, la ligne `AddKeyslot`/`RemoveKeyslot`/`ChangeMasterPassword` en regroupant trois — sont exactement celles dont le message porte, dans un sens ou dans l'autre, le mot de passe maître, les octets du fichier-clé ou la clé de récupération. Elles sont réservées à `Terminal` **par cette propriété et par elle seule** — pas parce que le CLI serait « plus proche » de l'agent. Les lignes restreintes à `Terminal, Renderer` le sont pour une raison différente et plus faible : ce sont des opérations de gestion ou d'exposition dont le document liant §6.6 et §5.1 excluent une page web, sans que le secret de classe supérieure y soit en jeu.

Cinq décisions structurantes derrière ce tableau :

**`RequestUnlockWindow` est la seule voie de déverrouillage d'un `Renderer` ou d'un `Browser`, et ne porte aucun secret.** Le message est vide de champ sensible : il ne transporte ni identifiant, ni mot de passe, ni fichier-clé, ni indication de ce qu'il faudra saisir — il demande simplement à l'agent de faire apparaître **sa propre fenêtre de déverrouillage native** (`docs/j2b-spec.md` §5.2), où la saisie a lieu entièrement hors du client demandeur. **Sur machine non enrôlée, c'est aussi dans cette fenêtre que l'utilisateur désigne son fichier-clé, et c'est l'agent qui le lit** (`docs/j2b-spec.md` §5.3) : sans cela, ce message — seule voie de déverrouillage de `Renderer` et de `Browser` — ne mènerait à aucun déverrouillage possible tant qu'aucune machine n'est enrôlée. Ce n'est pas une entorse à la règle du §1 : aucun chemin ne traverse le pipe, et aucun client ne lit ce fichier pour le compte de l'agent. Sa réponse ne dit que « demande reçue » ; elle n'attend pas le résultat du déverrouillage, que le client apprendra par l'événement d'état comme n'importe quel autre observateur. Il est autorisé à **toutes** les classes parce qu'il n'expose rien à protéger : le restreindre ne défendrait aucun actif, alors que l'ouvrir à toutes évite un cas particulier de plus dans le contrôle d'autorisation. En J2a, où aucune fenêtre native n'existe encore, il répond `NotYetSupported`.

**`RevealSecret` est nominatif, champ par champ, et porte sa raison.** Le client nomme lequel du mot de passe, de la note ou de la graine TOTP il réclame, **et fournit un motif (`raison`)** — une valeur close plutôt qu'un texte libre : repli manuel, autofill, copie, affichage. Le document liant §5.1 est normatif sur ce point — « obtenir un secret exige un `RevealSecret { id, origine, raison }` nominatif et journalisé » — et l'omettre reviendrait à rendre irréalisable, sans révision du protocole, la piste d'audit que §5.1 promet déjà. La forme exacte de l'énumération et son usage dans un journal restent différés (§10 point 7) ; ce qui est fixé ici est que le champ existe et transite dès ce jalon, jamais qu'il soit déjà exploité. Un client `Browser` qui demande la graine reçoit `ClientNotAllowed` avant même toute lecture du coffre : ce refus est vérifié avant de consulter la moindre règle d'origine, parce que le document liant §6.6 ne fait aucune exception fondée sur l'origine.

**L'origine navigateur ne porte que des faits bruts** — schéma, hôte sous sa forme punycode, port, et si le formulaire vit dans une iframe tierce. **Aucun champ « domaine enregistrable déjà calculé » n'existe**, précisément pour que le calcul par la Public Suffix List reste celui de l'agent, comme le document liant §6.1 et §6.2 l'exigent. Il n'y a tout simplement pas de champ où écrire un verdict pré-calculé : l'inversion de la décision de sécurité vers le composant le plus exposé devient impossible à committre par erreur plus tard. L'origine est **obligatoire** pour un client `Browser` — son absence n'est jamais interprétée comme « aucune restriction » — et **interdite** pour un client `Terminal` ou `Renderer`, dont aucun n'a de notion de page. Que `Renderer` linke un moteur de rendu web ne lui donne pas d'origine à déclarer : sa fenêtre est celle de SidVault, pas celle d'un site, et lui laisser porter une origine reviendrait à lui offrir un champ où mentir sur un contexte qu'il n'a pas.

**La création d'un coffre est en deux temps, et n'est ouverte qu'à `Terminal`.** `CreateVault` construit le coffre en mémoire et renvoie une fois, et une seule, le fichier-clé et la clé de récupération — c'est précisément ce qui le réserve à `Terminal` : sa réponse porte les deux secrets qu'un moteur de rendu web ne doit jamais voir, et la clé de récupération ouvre le coffre à elle seule. **Rien n'est écrit sur disque à ce stade.** `ConfirmVaultCreation` déclenche la première écriture, et est réservé à la même classe pour que la séquence ne puisse pas être coupée en deux entre deux classes différentes. C'est l'application structurelle de l'exigence du document liant §4.8 — refuser de considérer l'initialisation terminée avant confirmation explicite — plutôt qu'une case à cocher côté interface qu'un client pourrait omettre. Une déconnexion, l'expiration du minuteur propre à cet état (300 s par défaut, §3.1), ou un `Lock` **venu de la classe `Terminal`** avant confirmation détruit le coffre en attente : une coupure à cet instant reproduit exactement le cas « aucun coffre », sans perte possible puisqu'il n'y a encore rien à perdre — aucun fichier coffre n'a jamais été écrit. Un `Lock` venu de `Renderer` ou de `Browser` ne le détruit pas, pour la raison développée juste en dessous.

**Un `Lock` reçu en état Création en attente ne produit son effet destructeur que s'il provient de la classe `Terminal`, ou d'une déconnexion.** C'est la formulation normative de la règle ; elle est reprise, désormais à l'identique, au §3 (l'événement `Lock { classe }` qui la rend exprimable dans une fonction pure), au §3.2 (ligne de routage dédiée), au §3.3 (transitions T0''' et T0'''') et au §3.6 (ligne d'effacement). `Lock` reste ouvert à `tous` (§3.2) parce qu'un verrouillage défensif immédiat ne coûte rien à personne dans les autres états — mais l'état Création en attente porte un matériel qui ne réapparaîtra plus jamais (la clé de récupération n'est ni relisible ni réémise, §6.5, `docs/format-svault.md` §8.2), et seule la classe qui a pu déclencher `CreateVault` a un intérêt légitime à y mettre fin. Un `Lock` reçu de `Renderer` ou de `Browser` pendant cette fenêtre est donc un **no-op** sur l'état de création en attente : sans cette restriction, une connexion de la classe la moins privilégiée du système pourrait faire disparaître, par un seul message sans confirmation ni geste, le seul instant de la vie d'un coffre où sa clé de récupération existe sous une forme récupérable — un déni de service pire qu'un verrouillage ordinaire, puisqu'irréversible. Ni `Renderer` ni `Browser` ne peuvent de toute façon avoir déclenché `CreateVault` (réservé à `Terminal` ci-dessus) : cette restriction ne retire donc aucune capacité qu'ils avaient légitimement.

**Ce qui n'est délibérément pas exprimable, sans exception :**

1. **Un message « donne-moi le coffre ».** Il n'existera aucune variante renvoyant plusieurs corps secrets en une fois. Obtenir un secret coûte toujours un aller-retour par entrée.
2. **Le secret de machine brut, dans les deux sens.** Ni le client ne l'envoie, ni l'agent ne le renvoie : il est scellé et descellé entièrement à l'intérieur de l'agent (J2b).
3. **La graine TOTP vers un client `Browser`**, quel que soit le prétexte. L'autofill du code passe exclusivement par `TotpCode`, qui ne renvoie qu'un code et son délai d'expiration.
   **Le mot de passe maître, les octets du fichier-clé et la clé de récupération vers un client `Renderer`**, dans les deux sens et quel que soit le message. Ce n'est pas une politique appliquée message par message mais une propriété du catalogue : les seuls messages qui portent ces trois valeurs sont ceux réservés à `Terminal`, et il n'en existe aucun autre où les loger.
4. **Un export brut du fichier, ou une restauration par chemin.** Aucun message n'accepte de chemin de fichier, dans aucun champ : un client ne peut jamais désigner ce que l'agent ouvre, écrit ou restaure. La seule valeur ressemblant à un chemin que le protocole transporte est **sortante** et purement diagnostique — le nom du fichier de conflit dans `WriteConflict` (§2.1, §2.4) — et aucun message ne l'accepte en retour. Le script de déchiffrement de référence destiné aux auditeurs est un artefact autonome, sans rapport avec ce protocole.
5. **La modification de configuration.** Absente du catalogue de J2a — `config.toml` s'édite à la main (§2.6). Non tranché plutôt qu'arbitrairement inclus (§10).

### 5.2.1 L'événement `StateChanged`

Le seul type de trame que le catalogue ci-dessus ne sollicite jamais : elle n'est la réponse à aucune requête, l'agent la pousse de sa propre initiative.

**Émission.** À chaque transition réussie de la machine à états (§3.3) vers un état de destination différent de l'état de départ, quel qu'ait été le déclencheur — message d'un client, minuteur, événement système injecté. Une transition qui laisse l'état inchangé n'émet rien : l'événement signale un changement observable, jamais un battement de vie. Les deux auto-boucles du §3.3 sont exactement les cas visés — **T8** (Verrouillé restant Verrouillé sur un échec d'authentification, y compris le deuxième et les suivants) et **T0''''** (`Lock` de classe `Renderer` ou `Browser` reçu en Création en attente). La rédaction précédente citait ici T5, qui est la fermeture de session et n'est pas une auto-boucle du tout.

**Contenu.** Uniquement le nom du nouvel état (§3.1) — jamais un secret, jamais un identifiant d'entrée, jamais le déclencheur d'origine au-delà de ce que §3.1 conserve déjà en mémoire (non secret).

**Diffusion et abonnement.** À **tous** les clients actuellement connectés, sans message d'abonnement séparé : être connecté au pipe suffit, symétriquement à la règle du §4.1 selon laquelle l'agent sert tous ses clients de façon concurrente. Aucun client ne peut se désabonner ; ignorer l'événement côté client est toujours possible et sans conséquence protocolaire.

**Corrélation d'une trame non sollicitée.** Le format de trame (§5.1) place un identifiant de corrélation hors du corps CBOR, y compris pour cette trame qui ne répond à aucune requête. La valeur réservée `0` (§5.1) le signale : un client qui reçoit une trame corrélée à `0` sait, avant même de décoder le corps, qu'il lit un événement et non une réponse en attente sur l'un de ses identifiants en vol.

**C'est ce mécanisme, et lui seul, qui rend vraie la phrase du §5.2 sur `RequestUnlockWindow`** : « elle n'attend pas le résultat du déverrouillage, que le client apprendra par l'événement d'état comme n'importe quel autre observateur ». Sans cette section, cette phrase n'aurait eu aucun support normatif.

### 5.3 Modèle d'erreurs

`sidvault-core` compte seize variantes d'erreur ; les exposer telles quelles violerait une propriété que le noyau construit avec soin. Le tri retenu regroupe en particulier :

- **`InvalidCredentials`** — mot de passe, fichier-clé ou clé de récupération incorrects, **ou** aucun keyslot de ce type : indistingués à dessein. **Précision qui manquait ici** : ce n'est *pas*, contrairement à ce qu'une version antérieure de cette phrase affirmait, « comme le noyau le fait déjà » — `sidvault-core` distingue en réalité `NoMatchingKeyslot` (aucun keyslot ne correspond) d'une clé de récupération structurellement malformée (`MalformedRecoveryKey`, échec de sa somme de contrôle, `docs/format-svault.md` §9.2 point 6). Le protocole choisit **délibérément** de refondre les deux dans `InvalidCredentials` : un utilisateur qui a mal recopié sa clé de récupération n'apprend rien de plus, par le pipe, en distinguant « transcription fautive » de « mauvais secret » — il doit de toute façon retenter la transcription complète — et la distinction n'aiderait qu'un attaquant qui teste des hypothèses. Aucun oracle. Le noyau y range aussi `IntegrityFailure` : un keyslot du bon type existe mais aucun ne s'ouvre avec les facteurs fournis (mauvais mot de passe, fichier-clé ou secret de machine) — c'est la même famille de diagnostic, « mauvaise valeur », que les deux précédents.
- **`CorruptVault`** — pensé pour couvrir toute défaillance d'intégrité survenant **après** qu'un keyslot a validé les facteurs. Reprend le texte déjà validé du document liant §8, pensé pour un lecteur non technique. **Ce mapping est aujourd'hui exact, ce qu'il n'était plus depuis une régression désormais corrigée** (voir §2.5, `LockedVault::unlock` dans `crates/sidvault-core`) : une correction antérieure avait fait retomber dans `IntegrityFailure` à la fois « mauvais mot de passe » et « index corrompu ou incohérent avec les corps d'entrées », deux causes que le noyau ne distinguait alors plus lui-même — ce paragraphe recommandait en conséquence de tout mapper sur `InvalidCredentials`, au prix de rendre une vraie corruption indétectable par ce chemin. Le noyau porte désormais une troisième variante, `VaultCorrupted`, atteinte **uniquement** après qu'un keyslot s'est ouvert (l'index n'authentifie pas, ou l'index et les corps d'entrées décrivent des ensembles différents) : elle ne peut plus se confondre avec un mot de passe incorrect, puisqu'`IntegrityFailure` d'`unlock` ne couvre plus que la phase de résolution des facteurs (§2.5). **La correspondance retenue est donc directe et sans compromis** : `IntegrityFailure` → `InvalidCredentials`, `VaultCorrupted` → `CorruptVault`. `CorruptVault` reste par ailleurs exact pour toute défaillance détectée **après** un déverrouillage réussi — `AddKeyslot`, `RemoveKeyslot`, `ChangeMasterPassword`, `CreateEntry`/`UpdateEntry` sur un coffre déjà `UnlockedVault` — puisque ces chemins ne repassent jamais par une tentative de facteurs.
- **L'offre de restauration de sauvegarde (§2.5.1) suit `CorruptVault`, et seulement lui.** Elle n'est jamais déclenchée par `InvalidCredentials` : un mot de passe mal tapé ne doit jamais faire croire à l'utilisateur que son coffre est endommagé, exactement le faux diagnostic que l'ancien mapping par défaut cherchait à éviter en se privant de tout diagnostic. Avec `VaultCorrupted` distinct, ce compromis n'est plus nécessaire : l'agent peut proposer la restauration en confiance, précisément parce que ce chemin n'est plus jamais emprunté sur une simple faute de saisie.
- **`UnsupportedVaultFormat { version }`** — distingué du précédent parce que le remède n'est pas « restaurer une sauvegarde » mais « mettre à jour SidVault ». Le numéro de version n'est pas un secret.
- **`TooManyKeyslots`** — miroir direct de la variante du même nom dans `sidvault-core` : `MAX_KEYSLOTS` (32, `docs/format-svault.md` §2) est atteint, `AddKeyslot` ne peut pas ajouter un slot de plus.
- **`WriteConflict`** — le compteur de génération a divergé entre la lecture et l'écriture (§2.4) : les changements de la requête sont préservés chiffrés dans `vault.svault.conflict-<horodatage>`, jamais appliqués, jamais perdus. **L'erreur porte le nom de ce fichier** — le seul cas où le protocole transporte une valeur ressemblant à un chemin, sortante et jamais acceptée en retour (§2.1). Ce que J2a fait ensuite de ce fichier — rien, et délibérément — est au §2.4 ; sa résolution est une exigence reportée avec son jalon propriétaire (`docs/design.md` §13).
- **`Internal`** — jamais de détail. Le contenu réel reste dans le journal de l'agent, indexé par l'identifiant de corrélation de la requête fautive.

**Ce qui traverse le fil et ce qui reste local.** L'agent journalise en local l'erreur complète du noyau avec l'identifiant de corrélation ; le client ne reçoit que la catégorie. Arbitrage assumé entre diagnosticabilité et fuite d'information : un attaquant qui parle au pipe est déjà un adversaire local significatif, et il n'apprend jamais, par le protocole, laquelle de ses hypothèses de mot de passe était la plus proche. La seule personne qui voit le détail est celle qui peut déjà lire le journal de l'agent.

### 5.4 Versionnage

**Correspondance exacte, refus net sinon.** `Hello` est le premier message obligatoire ; l'agent répond `ProtocolVersionMismatch` puis ferme la connexion si les versions diffèrent, avant qu'aucun autre message ne soit traité. Le nombre de clients officiels est fermé et connu ; une politique fine de compatibilité par variante serait de l'ingénierie prématurée. Le scénario visé n'est pas hypothétique : le document liant §7.5 exclut toute mise à jour automatique, donc un utilisateur peut parfaitement mettre à jour un client par winget sans redémarrer l'agent résident. Un refus explicite — « redémarrez l'agent SidVault » — vaut mieux qu'une compatibilité partielle silencieuse dont personne n'a vérifié les cas limites.

Conséquence utile : puisque l'égalité stricte précède tout autre échange, aucun enum du protocole n'a besoin de tolérer une variante inconnue à l'exécution. C'est ce qui permet d'ajouter librement des messages dans une version ultérieure sans concevoir dès maintenant un mécanisme de dégradation gracieuse.

### 5.5 Totalité du codec

Le document liant impose `panic=abort` pour l'agent : un fichier de vidage mémoire contiendrait la clé de coffre en clair, et ce risque est irréversible là où un redémarrage de l'agent coûte quelques secondes. `panic=abort` désactive le déroulement de pile pour tout le binaire — il n'existe donc **aucune interception par connexion**, et une panique dans la tâche servant un client termine le processus entier.

**La discipline qui remplace l'isolation promise : le codec du protocole doit être total sur toute entrée, prouvé par fuzzing**, exactement comme J1 le prouve pour le parseur de coffre. Une panique qui survient malgré tout est un bug, et l'abandon du processus est le comportement correct. Le document liant a été amendé en conséquence.

---

## 6. Le client `sidvault`

> Le CLI est un client du pipe comme un autre : il ne linke jamais `sidvault-core`, ne fait aucune cryptographie, et ne détient jamais la clé de coffre.

Sa raison d'être dans J2a est de rendre l'agent vérifiable de bout en bout avant qu'aucune interface graphique n'existe.

**Une phrase de cette section a été retirée : « il n'a accès à rien que l'interface graphique n'aura pas ».** Elle était vraie tant que les deux étaient rangés dans un même « palier local », et elle est fausse depuis que la classification se fait par capacité (§4.3). Le CLI est de classe `Terminal` et l'interface Tauri de classe `Renderer` : le CLI peut lire et transmettre le mot de passe maître et recevoir le fichier-clé et la clé de récupération, ce que l'interface graphique ne pourra **jamais** faire, ni en J3 ni après. Ce n'est pas un privilège transitoire à retirer quand l'interface existera, c'est une différence permanente entre deux classes de client. La seule chose que le CLI perdra en J2b est la **création de coffre en usage ordinaire**, verrouillée derrière un indicateur de développement explicite dès que le kit natif existe (`docs/j2b-spec.md` §8.4) — pour une raison de surface d'affichage, pas de classe. Le message `CreateVault` lui-même reste accepté de la classe `Terminal` : le retirer du protocole priverait le projet de tout chemin de création jusqu'à ce qu'une entrée native existe, ce qu'aucun jalon ne livre encore (`docs/design.md` §13).

### 6.1 Saisie du mot de passe maître

Le CLI lit le mot de passe maître par une **invite masquée dans le terminal**, et le transmet immédiatement à l'agent par le pipe.

**La contrainte réelle est que ni le mot de passe maître, ni les octets du fichier-clé, ni la clé de récupération ne transitent jamais par un moteur de rendu web.** Le CLI ne linke aucun moteur web, n'affiche rien, ne conserve rien et transmet directement : c'est exactement ce qui définit la classe `Terminal` (§4.3), et c'est à ce titre — jamais parce qu'il tourne sur la même machine — qu'il est autorisé à lire le mot de passe maître. La formulation antérieure du document liant, une énumération de deux surfaces écrite quand l'architecture comptait quatre composants, l'excluait par accident d'énumération ; le document liant a été amendé (§5.2 point 3, §7.1).

**Le coût, énoncé explicitement :** un processus de plus détient transitoirement le mot de passe maître. Il est atténué par les mêmes défenses que celles qui protègent le pipe — vérification d'empreinte du binaire client, ACL restreinte au SID — par l'effacement immédiat du tampon après transmission, et par le fait que l'invocation est un geste délibéré de l'utilisateur, jamais un lancement automatique.

Ce qui reste interdit, sans exception :

- **Aucun mot de passe en argument de ligne de commande.** Il finirait dans l'historique du shell et dans la liste des processus.
- **Aucune variable d'environnement, aucun fichier, aucune lecture sur l'entrée standard** pour le mot de passe maître. Aucun script ne peut déverrouiller le coffre sans qu'un humain tape au clavier. C'est une limite réelle et assumée : SidVault est un outil de bureau personnel, pas un dépôt de secrets serveur, et un mode « batch » avec mot de passe en variable d'environnement est exactement la convenance dangereuse que le modèle de menace P2 interdit.
- **Aucune persistance.** Le tampon de saisie est d'un type effaçable, effacé dès la trame émise.

La saisie masquée est écrite directement en Win32 — désactiver l'écho sur la console, lire, restaurer — une vingtaine de lignes, plutôt qu'une dépendance tierce pour une fonction aussi ciblée. L'analyse d'arguments, elle, utilise `clap` : les arguments de ligne de commande sont par nature publics, une bibliothèque compromise à cet endroit n'ouvrirait aucune surface qu'un attaquant n'a pas déjà, et réécrire à la main un analyseur pour une dizaine de sous-commandes imbriquées serait la façon la plus sûre d'introduire un vrai bug.

### 6.2 Commandes

```
sidvault
├── status                     lecture seule, toujours disponible
├── init  --keyfile-out <chemin>   création du coffre (§6.5)
├── unlock                     invite masquée, --keyfile <chemin> si machine non enrôlée
├── lock
├── list                       [--folder] [--tag] [--search] [--json]
├── show <sélecteur>           [--field password|note|totp] [--reveal | --copy] [--json]
├── add                        [--kind] [--title] [--username] [--url]... [--folder]
│                              [--tag]... [--generate <options>] [--json]
├── edit <sélecteur>           mêmes options, toutes facultatives
├── remove <sélecteur>         [--yes]
├── generate password|passphrase   [--copy | --print] [--json]
├── totp <sélecteur>           [--copy] [--json]
└── keyslot list               [--json]
```

**Sélecteur d'entrée.** Identifiants affichés en hexadécimal minuscule, avec un préfixe court de huit caractères dans `list`, sur le modèle des empreintes Git courtes. `show`/`edit`/`remove`/`totp` acceptent un préfixe d'identifiant s'il est unique, à défaut une correspondance exacte de titre si elle est unique ; en cas d'ambiguïté le CLI refuse et liste les candidats avec leur identifiant complet — jamais de choix implicite du premier résultat sur un objet aussi sensible.

**Génération.** Elle passe par l'agent bien qu'elle n'ait besoin d'aucune donnée du coffre : l'alphabet, la liste EFF embarquée et l'échantillonnage sans biais vivent dans `sidvault-core`, que le CLI ne linke pas. Faire passer la génération par l'agent garantit une unique implémentation dans tout le système plutôt que trois copies dont l'entropie réelle pourrait dériver sans que personne ne le remarque.

**`keyslot list` est en lecture seule.** L'ajout, la révocation et le changement de mot de passe maître existent dans le protocole pour la classe `Terminal` — dont le CLI est le seul membre en production — mais aucune commande CLI ne les expose en J2a : l'enrôlement de machine dépend de J2b, et la révocation manque encore d'une ré-authentification (§10).

### 6.3 Comment les secrets sortent de l'outil

Trois niveaux, du moins au plus exposé :

1. **Presse-papiers**, comportement par défaut pour tout secret persistant. **C'est l'agent qui écrit dans le presse-papiers, jamais le CLI** : le CLI est un processus court qui ne peut pas rester vivant vingt secondes pour garantir l'effacement, et l'agent est de toute façon déjà le dépositaire de la clé. Le secret ne traverse alors aucun processus supplémentaire. Ce chemin dépend de J2b (§9 de `docs/j2b-spec.md`) et répond `NotYetSupported` en J2a.
2. **Impression dans le terminal**, seulement derrière `--reveal` ou `--print`, jamais par défaut, toujours accompagnée d'un avertissement sur la sortie d'erreur — émis à chaque exécution, jamais une fois pour toutes : qui script `--reveal` en boucle doit revoir l'avertissement en boucle. Le comportement ne change **pas** silencieusement selon que la sortie est un terminal ou non : le flag explicite est le garde-fou, pas la détection de terminal.
3. **Rien du tout** — la clé de coffre, les octets d'un keyslot : aucune commande ne les fait sortir de l'agent.

**Exception assumée : le code TOTP s'imprime par défaut.** Le document liant fait déjà ce choix pour l'extension navigateur, et un code auto-expirant en trente à soixante secondes a une fenêtre d'exploitation bornée, sans commune mesure avec un mot de passe permanent. Coût si ce choix est mauvais : un enregistrement d'écran capture un code encore valide quelques secondes.

`--json` ne change **jamais** la politique de visibilité : un champ secret non demandé est simplement **absent** de l'objet, pas présent à `null` ni masqué par une chaîne — son absence est structurelle, pas cosmétique, pour qu'un script mal écrit ne puisse pas la contourner par inadvertance.

Quand l'entrée standard n'est pas un terminal, `add`/`edit` sans moyen de saisie et `remove` sans `--yes` **échouent immédiatement** avec un message clair plutôt que de bloquer sur une saisie qui ne viendra jamais. Aucun raccourci de saisie non interactive n'est ouvert en compensation.

### 6.4 Codes de sortie

`0` succès · `2` erreur d'utilisation · `3` agent injoignable · `4` coffre verrouillé · `5` sélecteur introuvable · `6` sélecteur ambigu · `7` coffre ou entrée corrompu · `8` pas de générateur TOTP · `9` paramètres de génération invalides · `10` identifiants refusés · `11` temporisation active.

Les codes `4`, `5` et `7` sont délibérément distincts : aucun de ces trois cas n'est un secret à deviner, ce sont des états opérationnels normaux à distinguer clairement pour l'utilisateur. La discipline à tenir est plus modeste : ne jamais imprimer la variante interne de l'erreur du noyau, seulement les phrases canoniques du document liant §8 — pour ne pas transformer un message de diagnostic en canal d'information sur l'implémentation du format.

### 6.5 Premier lancement

1. `sidvault status` signale l'absence de coffre.
2. `sidvault init` : invite masquée du mot de passe maître, saisie deux fois. Envoie `CreateVault`.
3. L'agent construit le coffre en mémoire et renvoie **une seule fois** le fichier-clé et la clé de récupération. **Rien n'est écrit sur disque.**
4. Le CLI écrit le fichier-clé au chemin exigé par `--keyfile-out`, affiche la clé de récupération en Base32 groupée précédée de l'avertissement du paragraphe suivant, et exige une confirmation explicite tapée par l'utilisateur.
5. `ConfirmVaultCreation` : première écriture atomique, coffre à l'état Déverrouillé.

**Le fichier-clé n'est jamais conservé par l'agent.** Il est remis à l'utilisateur, qui le range où il l'entend, et doit être présenté à chaque déverrouillage tant que la machine n'est pas enrôlée. Le placer par défaut à côté du coffre annulerait sa fonction de poivre : un vol de machine livrerait les deux facteurs d'un coup, ce qui violerait P1.

**Avertissement porté par cette séquence, à afficher tel quel.** L'affichage de la clé de récupération dans un terminal **n'est pas le kit de récupération**. Le kit — mise en page imprimable, clé transcriptible et fichier-clé en QR code — est rendu et imprimé par la surface native de l'agent, en J2b (`docs/j2b-spec.md` §8). Or **la clé de récupération n'est jamais relisible** : `sidvault-core` ne la conserve que sous forme dérivée dans le keyslot, et son renouvellement est différé. Un coffre créé en J2a ne pourra donc jamais recevoir son kit imprimé rétroactivement : le CLI doit exiger de l'utilisateur qu'il transcrive la clé sur un support physique hors ligne **à cet instant**, et le dire sans détour. C'est le prix assumé de rendre J2a testable de bout en bout avant J2b ; il est signalé plutôt que masqué (§10).

**Exposition qui subsiste après l'affichage, à dire sans détour plutôt qu'à laisser deviner.** Une clé affichée dans un terminal n'en disparaît pas à l'instant où le CLI rend la main : elle reste lisible dans le défilement (scrollback) de l'émulateur, potentiellement dans un fichier d'historique si l'émulateur ou le shell en tient un, dans le tampon de tout multiplexeur de terminal en cours d'usage, et dans tout enregistrement d'écran ou toute session partagée ouverte au moment de l'affichage. Aucune de ces surfaces n'est sous le contrôle de SidVault. L'avertissement affiché par le CLI, en plus de demander la transcription immédiate, doit dire explicitement que l'historique du terminal contient désormais la clé et que la fenêtre doit être fermée une fois la transcription faite.

**Ce chemin est temporaire, et son retrait est une exigence, pas une intention.** La création de coffre par le CLI n'existe que parce que J2a doit être vérifiable de bout en bout avant qu'aucune surface graphique n'existe (même raisonnement que celui qui autorise le CLI à lire le mot de passe maître, §7.1 du document liant). Elle cesse d'être un chemin d'usage ordinaire dès que le kit natif de J2b existe (`docs/j2b-spec.md` §8), et **son verrouillage derrière un indicateur de développement explicite fait partie du critère de fin de J2b** (`docs/j2b-spec.md` §8.4) — pas une amélioration reportée à la discrétion de qui implémentera J2b. Un compromis livré sans condition de retrait devient permanent ; ce n'en est pas un ici. À noter, parce que la première rédaction de §8.4 offrait le choix : le retrait **pur et simple** de `CreateVault`/`ConfirmVaultCreation` a été examiné et écarté, faute d'un point d'entrée de création natif que J2b ne spécifie nulle part — l'écarter laissait J2b incapable de créer un coffre par quelque voie que ce soit. Le point d'entrée non développeur est une exigence reportée avec son jalon propriétaire (`docs/design.md` §13).

---

## 7. Ce que J2a exclut explicitement

- **Windows Hello, NCrypt, le scellement TPM** et donc l'enrôlement de machine, l'état Verrouillé-session effectif et le keyslot 2..n : J2b. `AddKeyslot` avec des identifiants de machine répond `NotYetSupported`.
- **L'icône de barre système et la fenêtre de déverrouillage native** : J2b.
- **Le rendu et l'impression du kit de récupération** : J2b.
- **La production réelle** des événements de verrouillage de station, de fermeture de session et de suspension : J2b. Leur consommation est J2a.
- **Le presse-papiers** : le message existe dans le protocole, l'implémentation Win32 est J2b.
- **La création de la tâche planifiée de démarrage** : l'installeur, J5.
- **Le manifeste d'empreintes installé et la racine protégée qui le porte** : l'installeur, J5. J2a implémente le format, la correspondance empreinte → classe et toute la vérification, mais alimente le tout par un manifeste de développement reconstruit à chaque démarrage, dont la garantie est explicitement nulle contre un attaquant capable d'écrire à côté de l'agent (§4.2.1).
- **Les règles d'origine anti-phishing** : le protocole porte tout ce dont la décision aura besoin, mais la décision elle-même est J4. En J2a, aucun client de classe `Browser` n'existe.
- **Le renouvellement de la clé de récupération** : `sidvault-core` le refuse encore ; le message `RenewRecoveryKey` (§5.2) existe et répond `NotYetSupported` pour ne pas re-verser le protocole quand il arrivera.
- **La modification de configuration par le pipe** (§5.2).
- **Un corpus de compatibilité de protocole au sens plein.** Un message CBOR n'est jamais stocké : il ne vit que le temps d'un aller-retour entre deux processus de la même machine. Ce qui est retenu à la place est un jeu de messages de référence, un par variante et par version de protocole, versionné dans le dépôt — non pour promettre une compatibilité illimitée, mais pour empêcher qu'un changement casse silencieusement le décodage d'une variante existante.

---

## 8. Stratégie de test

### 8.1 À quel niveau chaque couche est testée

| Couche | Niveau | Pourquoi celui-là |
|---|---|---|
| Machine à états et minuteurs | Unitaire, **exhaustif** quand le domaine est fini | Fonction pure. Un test d'intégration n'ajouterait que du bruit. Un produit état × déclencheur se dénombre — les **cinq** états du §3.1, `Création en attente` compris, contre chaque déclencheur du §3.2/§3.3 — : l'échantillonner aléatoirement serait accepter une couverture partielle sans raison |
| Cycle de vie du fichier | Intégration sur vrai système de fichiers + panne injectée à des points nommés | La garantie repose sur l'ordre réel des appels Win32 ; un double qui ne modélise pas cet ordre ne prouve rien |
| Sécurité de connexion au pipe | Intégration avec de **vraies** primitives Win32 | Aucune n'exige de bureau interactif. Les simuler reviendrait à tester une réimplémentation du contrôle plutôt que le contrôle |
| Codec | Unitaire + propriétés + fuzzing sur octets bruts | Fonction pure, miroir direct du décodage d'en-tête de J1 |
| Dispatch du serveur | Intégration sur flux en mémoire | Isole la logique du transport, permet de fuzzer des séquences sans le coût d'un vrai pipe |
| CLI | Unitaire + intégration sur flux en mémoire + **quelques** tests de bout en bout, sur ses commandes sans saisie | Les tests de bout en bout sont volontairement rares : lents et redondants partout sauf sur le câblage réel entre deux binaires compilés séparément |
| Invite masquée du CLI | **Validation manuelle écrite** (§9.1) | Elle exige un terminal réel par construction (§6.1, §6.3), et aucun mécanisme d'injection de console n'est ni spécifié ni souhaité |
| Scénario de bout en bout complet | Intégration, piloté par **`sidvault-testclient`**, client de classe `Terminal` (§9.1) | Le mot de passe maître vient du cas de test au lieu d'un TTY ; tout le reste — pipe réel, manifeste, autorisation, coffre réel — est exercé sans concession |

**Où un test serait du théâtre, et ce qu'il faut faire à la place.** Simuler la vérification d'empreinte revient à asserter contre soi-même : il faut lancer un vrai binaire imposteur depuis un chemin hors de la racine de confiance retenue au démarrage (§4.2.1) et vérifier qu'un vrai serveur le rejette — et, puisque le mode développement fait de la racine un répertoire inscriptible, également un imposteur **dans** la racine mais portant un nom non reconnu, seule des deux variantes qui n'existera plus en mode installé. Ce second cas n'est pas artificiel : la racine de développement *est* le répertoire de sortie de cargo, où des exécutables de test à nom suffixé d'un hachage sont déposés à chaque compilation (§4.2.1). Le test doit donc l'exercer avec un nom de cette forme précise, et non avec un nom inventé pour l'occasion. Vérifier qu'une révélation est refusée en état verrouillé « parce que ça compile » est une garantie réelle mais ne dit rien du contrat observable sur le fil : il faut en plus envoyer les octets et vérifier la réponse reçue. Vérifier qu'une fonction de rotation « a été appelée » sans jamais relire les fichiers produits est du théâtre de sauvegarde : une sauvegarde qui existe mais ne se déchiffre pas n'est pas une sauvegarde.

### 8.2 Propriétés

**Classes de confiance.** *(P17)* Pour **chaque** message du catalogue §5.2 croisé avec **chaque** classe du §4.3 — un produit fini, donc énuméré exhaustivement et non échantillonné — la réponse observée sur le fil est celle du tableau d'autorisation, et le refus des sept messages réservés à `Terminal` survient sans qu'aucun champ propre au message n'ait été décodé. *(P18)* Pour toute séquence de messages émise par un client de classe `Renderer` ou `Browser`, aucune réponse encodée ne contient, en sous-suite d'octets, les octets du fichier-clé ni ceux de la clé de récupération du coffre de test — la propriété qui rend vérifiable, plutôt que promise, la règle du document liant §7.1.

**Confidentialité.** *(P1)* Pour toute séquence de messages sans révélation, aucune réponse encodée ne contient, en sous-suite d'octets, un secret en clair du coffre de test. *(P2)* Une révélation nominative renvoie exactement le secret associé à l'identifiant demandé, et sa réponse ne contient les octets d'aucun autre secret du coffre. *(P3)* Dans **tout état autre que Déverrouillé** — les deux membres de la famille verrouillée (§3.1), mais aussi `Aucun coffre` et `Création en attente`, qui n'en font pas partie — tout message sensible reçoit sur le fil une erreur `VaultLocked` — jamais un succès, jamais un message qui distinguerait « coffre absent » de « coffre présent verrouillé » ni de « création non confirmée ». La propriété porte sur quatre états sur cinq, et non sur la seule famille verrouillée : c'est ce qui rend vraie la clause d'indistinguabilité qu'elle énonce.

**Machine à états.** *(P4)* Pour **toute** paire (état déverrouillé, déclencheur), la transition atteint un état de la **famille** verrouillée — au sens strict que le §3.1 lui donne, c'est-à-dire `Verrouillé` **ou** `Verrouillé-session`, et rien d'autre. La propriété porte sur la famille et non sur un état précis, faute de quoi elle serait fausse dès que le routage du §3.2 envoie un déclencheur vers Verrouillé-session ; elle porte sur une famille de deux membres, et non sur « tout état sauf Déverrouillé », faute de quoi elle serait satisfaite par un état portant encore une clé de coffre résidente. *(P20)* Pour les **trois** classes du §4.3 croisées avec l'état `Création en attente`, un événement `Lock { classe }` détruit le `UnlockedVault` en attente **si et seulement si** `classe = Terminal` ; pour les deux autres classes, l'état, la clé de coffre et la clé de récupération sont inchangés après traitement, et aucun `StateChanged` n'est émis. Trois cas, énumérés exhaustivement, exercés sur le fil et non seulement sur la fonction pure — c'est la propriété qui empêche la règle du §5.2 de redevenir inconditionnelle dans une des quatre sections qui l'énoncent. *(P21)* Sous une horloge injectée, l'état `Création en attente` est quitté vers `Aucun coffre` au plus tard une période de contrôle (§3.5) après l'expiration de `pending_creation_timeout_secs`, et **jamais avant** ce seuil ; après cette transition, aucun fichier coffre n'existe sur disque et un `ConfirmVaultCreation` reçoit `NoPendingVault`. *(P5)* Un déclencheur reçu alors que l'état est déjà verrouillé l'y laisse, sans panique et sans retour furtif à déverrouillé — le cas « double déclencheur » est le cas normal, pas un cas limite. *(P6)* Sous une horloge injectée avançant irrégulièrement, y compris par sauts brusques simulant une veille, aucun cycle de contrôle d'inactivité n'est silencieusement manqué.

**Fichier.** *(P7)* Pour une panne injectée à chacun des points nommés du pipeline d'écriture, le fichier présent après l'opération est **soit** intégralement l'ancien, **soit** intégralement le nouveau — « intact » signifiant ici que l'analyse et le déverrouillage réussissent et redonnent le contenu attendu, pas que les octets n'ont pas bougé. *(P8)* À tout instant de la rotation, la nouvelle sauvegarde existe et se déverrouille **avant** qu'une ancienne ne soit supprimée. *(P9)* Après N sauvegardes et une interruption arbitraire, le nombre de copies qui se déchiffrent effectivement est toujours ≥ min(N, quota). *(P13)* Le compteur d'échecs relu après une panne à n'importe quelle étape de son écriture n'est jamais inférieur à sa dernière valeur confirmée ni supérieur à sa valeur voulue. *(P16)* Une écriture tentée alors que la génération sur disque a changé produit un fichier `vault.svault.conflict-<horodatage>` qui se déchiffre avec les identifiants de la requête, **ne modifie jamais** `vault.svault`, et fait recevoir `WriteConflict` (§5.3) au client sur le fil — pas seulement un effet sur disque, un contrat observable de bout en bout.

**Protocole.** *(P10)* Pour toute suite d'octets arbitraire, le décodeur de trame retourne une erreur ou une trame incomplète, jamais une panique ni un débordement. *(P11)* Pour toute valeur de message syntaxiquement valide mais sémantiquement dégénérée, injectée dans le traitement de requête à partir d'un état arbitraire, aucune panique ne se produit — P10 éprouve la *forme*, P11 la *substance* : une valeur parfaitement décodable peut provoquer un accès hors bornes plus loin. *(P14)* Pour les quatre combinaisons (chemin sous la racine de confiance : oui/non) × (empreinte présente au manifeste : oui/non), seule (oui, oui) est acceptée — quatre cas, testés exhaustivement avec de vrais processus, la racine étant celle que le §4.2.1 retient au démarrage et non une constante `%ProgramFiles%` codée dans le test. *(P19)* La classe attribuée à une connexion acceptée est **exactement** celle que le manifeste associe à son empreinte, pour les trois classes ; un manifeste associant deux classes à une même empreinte fait échouer le démarrage de l'agent au lieu d'en accepter une. *(P15)* Une connexion qui se ferme à n'importe quel octet d'une trame en cours ne laisse ni tâche bloquée, ni panique, ni secret partiellement sérialisé conservé au-delà de la requête annulée.

**Temporisation.** *(P12)* Pour un nombre arbitraire d'échecs, le délai ne dépasse jamais le plafond, ne redescend jamais sans succès, et revient exactement à zéro après un succès.

**Aucune de ces propriétés ne prétend vérifier une invariance de latence.** Les réponses « coffre absent », « coffre verrouillé » et « identifiants refusés » ne doivent jamais différer par leur contenu — P3 le couvre — mais cette spécification n'affirme pas qu'elles ne diffèrent jamais par leur *temps de réponse*. Une mesure de latence en intégration continue partagée est bruitée au point d'être inexploitable comme preuve, et prétendre le contraire serait reproduire une faute déjà commise une fois dans ce projet. Limite assumée, pas travail restant caché.

### 8.3 Coupure et panne

**Niveau 1 — panne injectée au point nommé.** Le seam `AtomicWrite` permet de faire échouer, tronquer ou bloquer un appel précis. On ne tue pas le processus : on empêche l'appel Win32 suivant de réussir, ce qui produit le même état disque qu'une coupure à cet instant, sans sa variabilité. Rapide, déterministe, exécuté à chaque passage de la suite de tests.

**Niveau 2 — terminaison brutale réelle, en boucle.** Un harnais lance un sous-processus exécutant en boucle écrire → sauvegarder → attendre, et le termine sans arrêt propre à des instants tirés aléatoirement. Après chaque coupure, le fichier survivant doit être soit l'ancien, soit le nouveau, et doit se déverrouiller. Ce niveau capture ce que le niveau 1 ne modélise pas : le comportement réel du tampon du runtime et de l'allocateur au moment exact où le processus meurt. Aucun bureau requis.

**Ce qu'aucun des deux n'atteint : une vraie coupure d'alimentation.** Dans les deux cas le système d'exploitation reste vivant et termine les entrées-sorties déjà soumises. Vérifier ce cas exigerait une machine virtuelle avec cache d'écriture différé et arrêt brutal programmé, ou un banc physique. **Ce n'est ni un objectif de J2a ni de J2b** : c'est une limite de plateforme, à documenter avec la même honnêteté que le document liant documente l'absence de compteur monotone.

### 8.4 Fuzzing

Deux cibles, sur des fonctions pures, jamais sur un flux complet : le **décodeur de trame** sur octets bruts (P10), et des **séquences de messages métier** dérivées puis rejouées contre un agent de test sur flux en mémoire (P11). Compte tenu du §5.5, un crash trouvé par l'une ou l'autre n'est pas « le client fautif est déconnecté » mais « l'agent entier s'arrête » : c'est un déni de service local dans un gestionnaire résident, et c'est précisément la raison pour laquelle ces deux cibles doivent être au vert avant toute mise en production.

---

## 9. Critère de fin

### 9.1 Ce que le scénario de bout en bout traverse, et par quel client

**Le scénario automatisé est piloté par un client de test, jamais par l'invite terminal du CLI.** La règle du §6.1 est inchangée et le reste : le CLI ne lit le mot de passe maître que dans un terminal, et échoue quand l'entrée standard n'est pas un terminal (§6.3). Aucun mécanisme d'injection de console n'est spécifié, et aucun ne le sera : ouvrir un chemin par lequel un script pourrait alimenter l'invite du CLI reviendrait à créer exactement la convenance que le modèle de menace P2 interdit, pour la commodité d'un test.

**Le client de test s'appelle `sidvault-testclient`, et ce nom est une contrainte technique, pas une convention.** L'agent n'attribue de classe qu'à des noms de fichier connus et codés en dur (§4.2.1) : le client de test doit donc porter un nom **stable et prévisible**, ce qui interdit d'en faire un test d'intégration cargo. Cargo place les binaires de test sous des noms suffixés d'un hachage de compilation — `e2e-9c31f0a7b4d2e615.exe` — dans le **même** répertoire que l'agent ; ce nom change d'une compilation à l'autre et ne peut figurer dans aucune table codée en dur. Le client de test est donc une **cible binaire nommée du workspace** (`[[bin]] name = "sidvault-testclient"`), compilée comme les autres exécutables du projet, invoquée en tant que processus par les cas de test. Ce n'est pas un détail d'outillage : c'est ce qui fait exister l'entrée `sidvault-testclient.exe → terminal` du §4.2.1, sans laquelle le premier point du critère de fin du §9.2 est inatteignable.

**Le client de test est un client `Terminal` comme le CLI, et rien de plus.** Présent dans le répertoire de l'agent, il est donc inscrit au manifeste de développement en classe `terminal` (§4.2.1) ; il ne linke aucun moteur de rendu web, n'affiche rien, ne conserve rien, et transmet directement à l'agent par le pipe. La seule chose qui le distingue du CLI est **d'où lui vient le mot de passe maître** : du cas de test qui l'invoque, plutôt que d'une invite masquée. Le protocole accepte déjà `Unlock` avec des identifiants venant de cette classe ; **ce n'est donc ni une porte dérobée, ni un message de plus, ni un privilège qu'un client ordinaire n'aurait pas.** L'agent ne peut pas le distinguer d'un CLI et n'a pas à le faire : ce que le §4.3 garantit est qu'un moteur de rendu web ou une page ne peut pas se retrouver dans cette classe, pas qu'un seul binaire y figure.

Ce que ce client ne doit surtout pas devenir : un binaire livré. Il n'appartient pas au produit — il ne figure pas dans la table des composants de `docs/design.md` §3, et c'est voulu — n'est jamais installé, et n'a donc jamais d'entrée dans le manifeste écrit par l'installeur de J5 ; l'entrée du §4.2.1 qui lui donne une classe est **exclusive au mode développement**, et le mode installé ne connaît que les trois clients du produit. Il n'existe que dans l'arbre de compilation, comme tout autre harnais de test. Le fait qu'il soit une cible binaire nommée plutôt qu'un test d'intégration ne change rien à cela : c'est une contrainte d'identité de fichier, jamais une promotion au rang de composant livrable.

**Le chemin interactif du CLI est exercé séparément et à la main.** Invite masquée, échec propre quand l'entrée standard n'est pas un terminal, refus de toute autre provenance du mot de passe, effacement du tampon après émission : ces points font l'objet d'une procédure de validation manuelle écrite, exécutée une fois avant la clôture du jalon, dans le même esprit que la procédure manuelle de J2b (`docs/j2b-spec.md` §13). Le dire ainsi vaut mieux que de laisser croire qu'une suite automatisée couvre une invite qu'aucun exécuteur sans clavier ne peut atteindre.

### 9.2 Le critère

J2a est terminé quand, **sur un exécuteur Windows sans session de bureau interactive** :

- `cargo test --workspace` passe sans échec, y compris le scénario de bout en bout — agent réel démarré verrouillé, **`sidvault-testclient` réel** se connectant à un vrai named pipe, création de coffre avec confirmation, déverrouillage par mot de passe et fichier-clé, listage, révélation nominative d'un secret, verrouillage manuel, puis coupure injectée pendant une écriture ;
- le CLI réel, lancé comme un vrai processus, se connecte au même pipe, est accepté en classe `Terminal`, et exécute de bout en bout les commandes qui n'exigent aucune saisie de mot de passe maître — `status`, `list`, `generate`, `keyslot list` — contre un coffre déverrouillé par le client de test : c'est ce qui vérifie le câblage réel entre deux binaires compilés séparément, que le client de test seul ne prouverait pas ;
- la procédure manuelle du §9.1 sur l'invite du CLI a été exécutée et consignée ;
- les deux cibles de fuzzing tournent sans crash pendant une durée fixée en intégration continue ;
- le harnais de terminaison brutale ne produit, sur un grand nombre d'itérations, aucun fichier de coffre qui échoue à l'analyse ;
- un binaire imposteur — lancé hors de la racine de confiance retenue au démarrage, ou situé dans cette racine mais absent du manifeste (§4.2.1) — est effectivement rejeté par un vrai serveur de pipe.

---

## 10. Décisions restant à prendre

1. **Ré-authentification avant `ChangeMasterPassword` et `RemoveKeyslot`.** `sidvault-core` n'expose aucune méthode publique permettant de revérifier les identifiants courants sans repasser par tout le chemin de déverrouillage. Le protocole s'appuie donc uniquement sur « le coffre est déjà déverrouillé + le client est de classe `Terminal` » pour ces deux opérations, sans confirmation fraîche du mot de passe actuel. **C'est un manque de l'API de J1, pas seulement une question de conception J2** : une session déverrouillée laissée sans surveillance permet de changer le mot de passe maître ou de révoquer un keyslot. Combler ce manque exige une méthode publique non mutante dans `sidvault-core`, et conditionne la façon dont J2b pourra placer Windows Hello devant ces opérations.
2. **Base et plafond de la temporisation exponentielle** (§3.7). Proposition : base de l'ordre de la seconde, plafond de trente à soixante secondes. Aucun effet structurel, mais à fixer avant l'implémentation du compteur.
3. **Emplacement de rangement du fichier-clé recommandé à l'utilisateur** (§6.5). L'agent ne le conserve jamais ; reste à décider ce que l'outil recommande, et ce qu'il refuse — par exemple, doit-il avertir si le chemin fourni est dans le même répertoire que le coffre ?
4. **Marquage des coffres créés par le CLI avant J2b.** La clé de récupération n'étant jamais relisible, un coffre créé avant J2b ne recevra jamais son kit imprimé — conséquence irréversible acceptée (§6.5). Le verrouillage du chemin de création CLI derrière un indicateur de développement, dès que le kit natif de J2b existe, est en revanche déjà tranché : c'est une exigence du critère de fin de J2b (`docs/j2b-spec.md` §8.4), pas une question ouverte. Reste ouvert : faut-il, en attendant ce verrouillage, marquer ces coffres comme coffres de développement et refuser de les considérer comme des coffres de production ?
5. **Messages de configuration dans le protocole** (§5.2). Absents de J2a par choix explicite plutôt que par oubli. À concevoir au moment où un jalon les réclame, plutôt que d'en décider la forme ici par défaut.
6. **Renouvellement de la clé de récupération.** Le message `RenewRecoveryKey` (§5.2) existe et est rejeté, faute de support dans `sidvault-core`. Le jour où le noyau l'implémentera, sa réponse devra probablement porter le même matériel que `CreateVault` — non conçu ici.
7. **Journalisation.** Cette spécification précise ce que chaque message *porte* pour permettre un journal d'audit correct (`docs/design.md` §5.1), mais ne conçoit pas le journal lui-même : format, rotation, accès, interaction avec les sauvegardes.
8. **Noms de commandes et de flags en anglais, textes en français.** Choix retenu par cohérence avec l'usage des outils en ligne de commande et parce qu'un flag accentué pose un vrai problème de saisie sur console Windows. À valider explicitement avant d'être gravé dans l'aide, qui devient une interface publique dès la première version publiée.
9. **Le presse-papiers Windows est-il manipulable sur un exécuteur d'intégration continue sans session de bureau pleinement interactive ?** Réglé en une exécution de test sur l'exécuteur réellement utilisé. Si non, la part « intégration réelle » du presse-papiers bascule entièrement en J2b.
10. **Nécessité stricte du vidage du répertoire parent sous NTFS** (§2.2, étape 8) : confiance moyenne dans la recherche préalable, non revérifiée. Impact mineur si omis.
11. **Comportement de `ReplaceFileW` face à un tiers détenant la destination sans partage en suppression**, et face à un fichier « espace réservé » de synchronisation à la demande, si l'utilisateur déplace délibérément son coffre dans un dossier synchronisé. Tranché par un test direct avant d'écrire la gestion d'erreur définitive.
12. **Nombre exact de points d'injection de panne** (§8.3), à réaligner sur les étapes réellement retenues une fois l'implémentation Win32 écrite. Point de suivi, pas blocage.
13. **Fenêtre entre l'acceptation d'une connexion et l'ouverture du handle de processus** (§4.2) : signalée, non fermée. Reste à décider si une atténuation supplémentaire vaut son coût.
14. **Sort d'une révélation en vol au moment d'une suspension** (§3.4) : laisser terminer la réponse déjà engagée, ou l'annuler avant sérialisation. Le type doit être effaçable dans les deux cas ; le choix affecte marginalement le budget de deux secondes et se tranche sur mesure réelle.
