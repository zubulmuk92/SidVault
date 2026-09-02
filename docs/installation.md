# Installation, mise à jour, désinstallation

SidVault s'installe de deux façons. La plus simple : télécharger l'installeur
publié à chaque release et le lancer. La seconde : compiler depuis les
sources, avec deux scripts PowerShell qui font exactement ce qu'un installeur
ferait, en restant lisibles de bout en bout. Ni l'une ni l'autre n'attend
l'audit de sécurité que ce projet n'a pas encore reçu — voir l'avertissement
en tête du [`README`](../README.md) — et aucune des deux n'ouvre de connexion
réseau, à l'exception de celle que GitHub ou `cargo` font pour vous livrer
les octets.

Ce document décrit d'abord le chemin de la release, pour qui télécharge un
`.exe`. Le chemin des sources, à la fin, reste celui des développeurs.

## Installer depuis une release

### Télécharger

[github.com/zubulmuk92/SidVault/releases/latest](https://github.com/zubulmuk92/SidVault/releases/latest)

Chaque release publie trois fichiers :

| Fichier | Contenu |
|---|---|
| `SidVault-<version>-installeur.exe` | L'installeur — c'est lui qu'il faut lancer |
| `SidVault-<version>-binaires-x86_64.zip` | Les quatre exécutables nus, sans installeur autour |
| `SHA256SUMS.txt` | L'empreinte SHA-256 de chacun des deux fichiers ci-dessus et de chaque binaire qu'ils contiennent |

L'archive des binaires nus n'est pas destinée à l'installation courante —
l'installeur s'en charge. Elle existe pour que la vérification reste
praticable ; voir [`reproducible-builds.md`](reproducible-builds.md).

### « Windows a protégé votre ordinateur » — l'avertissement SmartScreen

Au premier lancement, Windows affichera un écran bleu : **« Éditeur
inconnu »**. C'est attendu, et ce n'est pas anodin : cet installeur n'est pas
signé, et il ne le sera pas. Une signature de code coûte de l'argent à un
tiers qui vous demande de lui faire confiance sur parole ; ce projet préfère
que vous vérifiiez vous-même ce que vous exécutez plutôt que de payer quelqu'un
pour vous dire de ne pas le faire. La confiance ne repose pas sur un
certificat, mais sur le fait que cet artefact est construit publiquement par
[un workflow que vous pouvez lire](../.github/workflows/release.yml), depuis
un commit que vous pouvez retrouver et recompiler vous-même.

Cela dit, un avertissement « Éditeur inconnu » existe pour de bonnes raisons
en général, et rien dans ce document ne vous demande de cesser d'y prêter
attention pour un autre logiciel non signé. Pour continuer : **Informations
complémentaires**, puis **Exécuter quand même**.

### Vérifier ce que vous avez téléchargé

`SHA256SUMS.txt` porte l'empreinte de l'installeur lui-même. Avant de
l'exécuter :

```powershell
Get-FileHash .\SidVault-<version>-installeur.exe -Algorithm SHA256
```

Comparez la sortie à la ligne correspondante de `SHA256SUMS.txt`. Une
empreinte différente signifie un fichier corrompu ou altéré en cours de
téléchargement, pas nécessairement une malveillance — mais dans les deux cas,
ne l'exécutez pas.

Cette vérification ne prouve que l'intégrité du transfert : n'importe qui
ayant compromis le dépôt ou le compte qui publie la release aurait pu
publier une empreinte assortie à un fichier modifié. Ce que la
reproductibilité des binaires ajoute par-dessus, et ce qu'elle ne couvre
pas (l'installeur n'en fait pas partie), est expliqué en détail dans
[`reproducible-builds.md`](reproducible-builds.md).

### Lancer l'installeur

Il n'y a **aucune page de choix de répertoire** : SidVault s'installe sous
`%ProgramFiles%\SidVault`, point. Ce n'est pas une simplification, c'est ce
qui rend l'installation utile : l'agent n'accorde sa confiance qu'aux
binaires situés sous cette racine, précisément parce que seuls les
administrateurs peuvent y écrire. Laisser choisir un dossier inscriptible par
votre propre compte annulerait cette garantie, et aucun avertissement
d'installeur n'est lu.

Il demande donc les **droits administrateur**, sans option pour s'en passer.
C'est pour cette même raison qu'il écrit dans les emplacements **machine** du
registre et de l'environnement plutôt que dans les vôtres — voir plus bas
« Ce que l'installation change ». Un installeur élevé qui écrirait des clés
per-utilisateur les écrirait dans la ruche de **l'administrateur** dont vous
avez saisi les identifiants à l'invite UAC, pas dans la vôtre : sur une
machine où vous n'êtes pas vous-même administrateur, l'installation
configurerait alors le mauvais compte, silencieusement. Les emplacements
machine évitent ce piège.

À la fin, l'installeur **démarre l'agent**, puis propose d'ouvrir SidVault.
L'agent est lancé sous **votre** compte, pas sous celui de l'administrateur
dont vous avez éventuellement saisi les identifiants à l'invite UAC : son tube
et son coffre sont nommés d'après votre session, et un agent lancé sous un
autre compte serait introuvable pour la fenêtre. Le raccourci du dossier
Démarrage, lui, prend le relais aux ouvertures de session suivantes.

La fenêtre s'ouvre donc sur un agent joignable, mais **sans coffre** : aucun
coffre n'est créé par l'installation elle-même. C'est `sidvault init`, sur
votre décision, qui en crée un — voir plus bas « Où vivent vos données ».

### Ce que l'installation change sur la machine

| Écriture | Emplacement |
|---|---|
| Quatre exécutables et l'extension | `%ProgramFiles%\SidVault\` |
| PATH | **machine** (`HKLM\...\Environment`), pas le vôtre |
| Raccourci de démarrage de l'agent | dossier **Démarrage commun**, pas le vôtre |
| Clés de native messaging | `HKLM\Software\Google\Chrome\NativeMessagingHosts\ch.sidvault.proxy` et l'équivalent Edge |
| Manifeste d'hôte natif | `%ProgramFiles%\SidVault\ch.sidvault.proxy.json`, liste d'autorisation **vide** |
| Manifeste d'empreintes des clients | `%ProgramFiles%\SidVault\clients.manifest.toml` |

Le raccourci commun n'est pas une approximation : le tube de l'agent est nommé
d'après le SID de l'utilisateur qui ouvre une session, et le coffre vit dans
son `%LOCALAPPDATA%`. Chaque personne qui ouvre une session sur cette machine
obtient donc **son** agent, servant **son** coffre — c'est la sémantique
voulue, pas un raccourci grossier posé pour tout le monde par erreur.

Le manifeste part avec une liste d'autorisation vide : tant qu'aucune
extension n'a été déclarée, le relais refuse tout appel. C'est la direction
sûre — une liste permissive laisserait passer n'importe quelle extension.

Le manifeste d'empreintes, lui, est ce qui fait tourner l'agent installé en
**mode installé** : il porte l'empreinte SHA-256 de chacun des trois clients
tels qu'ils viennent d'être copiés, et l'agent n'accepte de connexion que
d'un binaire dont l'empreinte y figure. Sans ce fichier, l'agent
reconstruirait sa liste en balayant son répertoire à chaque démarrage, ce qui
ne défend contre personne — et la fenêtre vous le dirait en ces termes sur son
écran d'accueil. Les ACL de `%ProgramFiles%` sont ce qui protège ce fichier ;
c'est la même raison qui interdit de choisir le répertoire d'installation.

**Jamais touché : `%LOCALAPPDATA%\SidVault`.** L'installeur ne crée pas de
coffre, ne le lit pas, ne le déplace pas.

### Charger l'extension et la déclarer

L'extension navigateur est livrée dans `%ProgramFiles%\SidVault\extension` —
aucun dépôt à cloner pour l'obtenir. Chargez-la non empaquetée :

1. `chrome://extensions` (ou `edge://extensions`)
2. Activer **Mode développeur**
3. **Charger l'extension non empaquetée** → choisir
   `%ProgramFiles%\SidVault\extension`
4. Relever l'identifiant que le navigateur lui attribue (32 lettres) — il
   n'existe pas avant cette étape et change si vous supprimez puis rechargez
   l'extension, d'où le fait que l'installeur ne le demande pas.

Puis déclarez cet identifiant auprès du relais : ouvrez **SidVault →
Paramètres → « Déclarer l'extension… »**, collez-le, validez. Une invite UAC
apparaît — c'est attendu, et c'est le point de tout ceci : le manifeste vit
sous `%ProgramFiles%`, que seuls les administrateurs peuvent modifier. C'est
exactement ce qui empêche un programme quelconque tournant sous votre compte
de déclarer sa propre extension au relais puis de lui faire remplir des
identifiants pour elle. Sans cette élévation, n'importe quel logiciel
malveillant local pourrait s'inviter dans la liste d'autorisation sans que
vous n'ayez rien approuvé.

L'équivalent en ligne de commande, depuis un terminal administrateur :

```powershell
sidvault declarer-extension <identifiant>
```

Dans les deux cas, **fermez complètement le navigateur puis rouvrez-le** :
Chrome et Edge ne relisent leur liste d'hôtes natifs qu'au démarrage.

Après quoi, Paramètres → **Diagnostiquer…** confirme que le relais est joint
et que l'extension figure bien dans la liste d'autorisation.

## Installer depuis les sources — le chemin des développeurs

Ce qui suit compile SidVault et l'installe sans passer par l'installeur
`.exe`. C'est le chemin à suivre pour auditer ce que vous installez avant
même qu'un binaire n'existe, ou pour construire depuis une modification
locale.

Deux scripts PowerShell font le travail :

| Script | Rôle |
|---|---|
| [`scripts/install.ps1`](../scripts/install.ps1) | Construit, copie, met dans le `PATH`, inscrit l'agent au démarrage |
| [`scripts/uninstall.ps1`](../scripts/uninstall.ps1) | Défait tout cela — jamais le coffre |

`scripts/install.ps1` exige des **droits administrateur**, depuis qu'un test
d'intrusion mené sur ce projet a démontré qu'un répertoire d'installation
inscriptible par l'utilisateur permettait à un programme quelconque du même
compte de se faire passer pour un client de confiance de l'agent — jusqu'à
exfiltrer un mot de passe sans jamais toucher à un navigateur. Le répertoire
d'installation vit désormais sous `%ProgramFiles%`, inscriptible aux seuls
administrateurs ; c'est la seule chose que ces droits servent à faire.

**Différence avec l'installeur `.exe` ci-dessus, et elle est délibérée** :
`install.ps1` écrit le `PATH` et le raccourci de démarrage dans les
emplacements de **l'utilisateur courant** (`HKCU`, dossier Démarrage
personnel), pas dans les emplacements machine. C'est cohérent tant que la
personne qui lance le script en administrateur est elle-même la personne qui
utilisera SidVault — le cas d'un poste de développement. Sur une machine
partagée où un utilisateur standard élèverait avec les identifiants d'un
autre compte, ce chemin configurerait le mauvais compte ; c'est précisément
ce que l'installeur `.exe` corrige pour la distribution publique (§4.3 de
`docs/conception/specs/2026-09-01-installeur-exe-design.md`).

Et, comme le reste du projet, **aucun appel réseau** — sauf celui que `cargo`
fait pour construire, si vous ne construisez pas séparément.

`scripts/uninstall.ps1` n'exige des droits administrateur que si le préfixe
visé est sous `%ProgramFiles%` — une installation antérieure sous
`%LOCALAPPDATA%\Programs\SidVault` (l'ancien emplacement par défaut) se
désinstalle sans droits élevés.

### Avant de commencer

- Windows 11, Windows PowerShell 5.1 (celui livré avec le système).
- Rust 1.97, fixé par [`rust-toolchain.toml`](../rust-toolchain.toml), sauf
  si vous passez `-SkipBuild` avec des binaires déjà construits.

Les deux scripts acceptent **`-WhatIf`**, qui affiche l'intégralité de ce
qu'ils feraient sans rien modifier. C'est la bonne façon de commencer —
`-WhatIf` n'exempte cependant pas `install.ps1` de l'exigence de droits
administrateur, vérifiée avant même la lecture des paramètres :

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\install.ps1 -WhatIf
```

À lancer depuis un PowerShell ouvert en « Exécuter en tant
qu'administrateur ».

`-ExecutionPolicy Bypass` sur cette seule invocation évite d'avoir à assouplir
la stratégie d'exécution de la machine pour lancer un script que vous venez de
lire.

### Installer

```powershell
.\scripts\install.ps1
```

| Option | Effet |
|---|---|
| `-Prefix <chemin>` | Installe ailleurs qu'à l'emplacement par défaut |
| `-SkipBuild` | Ne relance pas `cargo build --release` |
| `-WhatIf` | N'exécute rien, décrit tout |

L'emplacement par défaut est `%ProgramFiles%\SidVault`, c'est-à-dire
`C:\Program Files\SidVault`. Une installation antérieure sous
`%LOCALAPPDATA%\Programs\SidVault` (l'ancien défaut) est détectée et
signalée : désinstallez-la d'abord (`.\scripts\uninstall.ps1 -Prefix
"$env:LOCALAPPDATA\Programs\SidVault"`), sans quoi son agent, toujours actif,
empêcherait le nouveau de démarrer.

#### Ce que l'installation change sur la machine

Cinq choses, et rien d'autre :

1. **Le répertoire d'installation** reçoit quatre exécutables — `sidvault.exe`
   (la ligne de commande), `sidvault-agent.exe` (l'agent résident),
   `sidvault-ui.exe` (la fenêtre de bureau), `sidvault-proxy.exe` (le relais de
   l'extension) — et `LICENSE`. La licence voyage avec le programme parce que la
   GPL l'exige, pas par tradition.

   **Les quatre doivent rester dans ce même répertoire**, et ce n'est pas une
   question de rangement. L'agent n'accorde sa confiance qu'aux binaires situés
   sous sa propre racine : une fenêtre ou un relais déplacé ailleurs se verrait
   fermer la connexion sans explication, et le remplissage automatique
   échouerait sans que rien n'en dise la cause.
2. **Le `PATH` de l'utilisateur** (`HKCU\Environment`) gagne le préfixe, pour
   que `sidvault` s'appelle par son nom depuis n'importe quel répertoire.
   L'opération est idempotente : relancer le script ne duplique pas l'entrée,
   et une entrée existante est reconnue quelles que soient sa casse, sa barre
   oblique finale ou les variables d'environnement qu'elle contient.
3. **Le dossier Démarrage** reçoit un raccourci `SidVault Agent.lnk`, pour que
   l'agent tourne dès l'ouverture de session.
4. **Le relais est déclaré auprès des navigateurs.** Un fichier
   `ch.sidvault.proxy.json` est écrit dans le répertoire d'installation, et deux
   clés de registre le désignent :

   ```
   HKCU\Software\Google\Chrome\NativeMessagingHosts\ch.sidvault.proxy
   HKCU\Software\Microsoft\Edge\NativeMessagingHosts\ch.sidvault.proxy
   ```

   `HKCU` uniquement : jamais `HKEY_LOCAL_MACHINE`, donc aucun effet sur les
   autres comptes de la machine — cette écriture précise ne demande pas
   elle-même de droits administrateur, même si l'installation dans son
   ensemble en exige pour copier les exécutables (point 1).

   Ce fichier porte la **liste des extensions autorisées** à faire relayer.
   Sans `-ExtensionId`, cette liste est **vide** et le relais refuse tout — ce
   qui est la direction sûre. C'est aussi la liste que le relais relit lui-même
   au lancement, et jamais un argument de ligne de commande : voir
   [`extension.md`](extension.md) pour la raison, qui n'est pas cosmétique.
5. Rien d'autre. En particulier, **le coffre n'est ni créé, ni lu, ni
   déplacé** : c'est `sidvault init` qui le crée, quand vous le décidez.

Le `PATH` d'un terminal est lu à son ouverture : après une première
installation, **ouvrez un nouveau terminal**. Le script vous le dit
explicitement, et se tait quand ce n'est pas nécessaire.

### Ce qui n'est pas installé, et pourquoi

`target\release\` contient deux exécutables de plus, `sidvault-devtest.exe` et
`sidvault-testclient.exe`, qui restent où ils sont.

Pour le second, ce n'est pas de la propreté mais de la sécurité. Cette
installation écrit un manifeste d'empreintes (`clients.manifest.toml`, à côté
des exécutables) qui liste `sidvault.exe`, `sidvault-ui.exe` et
`sidvault-proxy.exe` — jamais `sidvault-testclient.exe`, qui n'existe qu'en
mode développement, où l'agent balaie lui-même son répertoire au lieu de lire
ce fichier (`crates/sidvault-agent/src/manifest.rs`, `docs/j2a-spec.md`
§4.2.1). Le livrer à côté de l'agent installé élargirait donc sa racine de
confiance à un binaire de test, pour aucun bénéfice. Ce manifeste est ce qui
protège réellement le nom `sidvault.exe` — celui qui a le droit de transmettre
le mot de passe maître : les ACL de `%ProgramFiles%`, inscriptibles aux seuls
administrateurs, garantissent qu'aucun processus de niveau utilisateur ne peut
le réécrire ni y ajouter un binaire de son cru.

### Charger et déclarer l'extension depuis les sources

Le répertoire `extension/` du dépôt se charge non empaquetée comme au chemin
de la release (`chrome://extensions`, Mode développeur, Charger l'extension
non empaquetée). Pour la déclarer, `install.ps1 -ExtensionId <identifiant>`
reste la voie prévue pour ce chemin — voir [`extension.md`](extension.md)
§13 pour le détail complet, y compris ce que le script écrit et pourquoi ces
écritures restent `HKCU`, cohérentes avec le reste de ce chemin.

## Le démarrage automatique

L'agent résident garde la clé du coffre en mémoire pour que le mot de passe
maître ne soit pas redemandé à chaque commande. Il doit donc tourner, et
démarrer avec la session — quel que soit le chemin d'installation choisi.

**Le mécanisme retenu est un raccourci dans un dossier Démarrage**, plutôt
qu'une clé de registre `Run` ou une tâche planifiée. Les trois font le même
travail ; celui-là est le seul que son propriétaire puisse voir, vérifier et
supprimer depuis l'Explorateur, sans éditeur de registre ni planificateur de
tâches. Pour un gestionnaire de mots de passe, qu'un élément lancé à
l'ouverture de session reste trouvable compte plus que l'élégance du
mécanisme : un démarrage automatique qu'on ne sait pas inspecter est
exactement ce qu'un logiciel malveillant cherche à imiter.

Pour le voir (chemin des sources — le dossier personnel) :

```powershell
explorer.exe shell:startup
```

Pour le voir (chemin de l'installeur `.exe` — le dossier commun à tous les
comptes) :

```powershell
explorer.exe "shell:common startup"
```

Les guillemets comptent : le dossier s'appelle `Common Startup`, avec une
espace. Sans eux, PowerShell passe deux arguments à `explorer.exe`, qui
n'ouvre alors pas ce dossier.

Le supprimer suffit à désactiver le démarrage automatique ; le reste de
l'installation continue de fonctionner, au prix du mot de passe maître
redemandé.

Deux choses à savoir sur cet agent aujourd'hui :

- **Il démarre toujours verrouillé** (`docs/design.md` §7.2). Un redémarrage
  de la machine ou du processus redemande le mot de passe maître ; rien n'est
  déverrouillé sans vous.
- **Il n'a pas encore son icône de barre système** et reste un exécutable
  console : le raccourci le lance donc en fenêtre réduite. Une fenêtre
  minimisée dans la barre des tâches est normale à ce stade du projet.

## Mettre à jour

**Chemin de la release** : téléchargez le nouvel installeur et relancez-le.
L'identifiant de l'application (`AppId` dans `packaging/sidvault.iss`) est
stable d'une version à l'autre : Windows reconnaît une installation
existante et met à jour en place plutôt que d'en créer une seconde.
L'installeur arrête l'agent en cours avant de remplacer les fichiers, comme
à l'installation initiale, et le relance à la fin — verrouillé, comme à
chaque démarrage : le mot de passe maître est redemandé.

**Chemin des sources** : reconstruire et relancer le même script, depuis un
PowerShell élevé comme à la première installation :

```powershell
.\scripts\install.ps1
```

Il arrête l'agent lancé depuis le préfixe (Windows verrouille l'image d'un
exécutable en cours d'exécution), remplace les fichiers, et laisse le `PATH`
et le raccourci en place puisqu'ils y sont déjà. Un agent qui tourne depuis un
**autre** répertoire — `target\release\` pendant le développement, par
exemple — est signalé et laissé tranquille.

Dans les deux cas, il n'y a **aucune mise à jour automatique** : l'engagement
de zéro appel réseau ne souffre pas d'exception, pas même pour un contrôle de
version.

Rappel de l'état du projet : le format `.svault` peut encore changer avant la
1.0. Sauvegardez avant de mettre à jour.

## Désinstaller

**Chemin de la release** : « Applications et fonctionnalités » (ou « Ajout /
suppression de programmes ») → SidVault → Désinstaller. C'est l'entrée que
l'installeur `.exe` crée et que `install.ps1` ne crée pas.

**Chemin des sources** :

```powershell
.\scripts\uninstall.ps1
```

Droits administrateur requis pour l'emplacement par défaut
(`%ProgramFiles%\SidVault`) ; pas pour une installation antérieure sous
`%LOCALAPPDATA%\Programs\SidVault`, désinstallée avec `-Prefix`.

Dans les deux cas, le désinstalleur arrête l'agent, supprime le raccourci de
démarrage, retire les clés de registre qui déclarent le relais auprès de
Chrome et d'Edge, retire l'entrée du `PATH` et efface le répertoire
d'installation — y compris le manifeste d'hôte natif et le manifeste
d'empreintes des clients qu'il contient. Ces deux fichiers ne sont pas
« installés » au sens d'Inno Setup, qui ne les connaît donc pas : le
désinstalleur les supprime explicitement. Un manifeste d'empreintes laissé
derrière lui décrirait des binaires disparus et ferait refuser tous ses
clients à un agent réinstallé plus tard au même endroit.

**Ce qu'aucun des deux ne peut défaire pour vous** : l'extension reste
chargée dans votre navigateur. Retirez-la depuis `chrome://extensions` ou
`edge://extensions`. Elle est inoffensive une fois le relais parti — elle n'a
plus rien à qui parler — mais elle continuera d'apparaître dans votre barre
d'outils.

**Un résidu bénin et assumé, propre au registre par-utilisateur.** Si vous
avez un jour utilisé le bouton « Réparer la connexion navigateur » de
SidVault, ou installé depuis les sources, une clé `HKCU` (par opposition aux
clés `HKLM` que l'installeur `.exe` pose et retire proprement) a été écrite
pour votre compte. Un désinstalleur élevé, qui agit au niveau de la machine,
ne peut pas nettoyer cette clé pour chaque compte qui existe sur la machine.
Son seul effet, une fois le manifeste supprimé, est que la clé pointe vers un
fichier qui n'existe plus : le navigateur ne trouve rien, et échoue en
silence, exactement comme s'il n'avait jamais entendu parler du relais. Le
diagnostic de SidVault, quand il tourne encore, l'aurait dit dans ces termes
mêmes : « La clé pointe vers …, mais ce fichier n'existe pas. » Rien à faire
si ce n'est le savoir.

**Il ne supprime pas le coffre, et aucune de ses options ne le supprime.**
Le coffre vit dans `%LOCALAPPDATA%\SidVault`, jamais dans le répertoire
d'installation — l'installeur `.exe` comme `install.ps1` ne l'ont jamais
touché. Le désinstalleur `.exe` le dit dans une boîte de dialogue à la fin,
en nommant ce chemin en toutes lettres ; `uninstall.ps1` affiche son chemin
et ce qu'il contient, puis s'arrête là. Un préfixe qui désignerait le dossier
du coffre, le contiendrait ou s'y trouverait est refusé par `uninstall.ps1`
avant toute action : il n'existe pas de réponse « oui » raisonnable à cette
question-là.

Pour supprimer vraiment vos données, il faut le faire soi-même, en sachant ce
que cela veut dire :

```powershell
Remove-Item -Recurse "$env:LOCALAPPDATA\SidVault"
```

Un coffre sans son fichier-clé et son mot de passe maître est
irrécupérable — c'est la propriété qui protège votre coffre en cas de vol de
la machine, et c'est la même qui rend cette suppression définitive.

## Où vivent vos données

Dans `%LOCALAPPDATA%\SidVault\`, jamais dans le répertoire d'installation, et
quel que soit le chemin par lequel SidVault a été installé.

| Fichier | Contenu | Perdu, que se passe-t-il ? |
|---|---|---|
| `vault.svault` | Le coffre chiffré | Tout est perdu, sauf sauvegarde |
| `vault.keyfile` | Le fichier-clé, second facteur de la dérivation | Le coffre ne s'ouvre plus depuis une nouvelle machine ; le kit de récupération est alors la seule issue |
| `backups\` | Copies horodatées, faites automatiquement avant chaque écriture | Rien, mais votre filet disparaît |

`%LOCALAPPDATA%` est choisi plutôt que `%APPDATA%` précisément parce qu'il
**n'est pas** répliqué par les profils itinérants : un coffre ne part pas sur
le réseau à cause d'une politique de domaine.

## Sauvegarder

Il n'y a rien à exporter : le coffre est un fichier, sa sauvegarde est une
copie de fichier.

```powershell
Copy-Item "$env:LOCALAPPDATA\SidVault\vault.svault" "D:\sauvegardes\vault-$(Get-Date -Format yyyyMMdd).svault"
```

La copie est sûre à tout moment : les écritures du coffre sont atomiques, un
lecteur ne voit jamais un fichier à moitié écrit.

Trois règles valent plus que la commande :

1. **Le fichier-clé se range ailleurs que le coffre.** Sur une clé USB
   conservée dans un autre lieu, par exemple. Les garder côte à côte annule
   l'intérêt du second facteur : qui prend le disque prend les deux.
2. **Une copie hors de la machine.** Une sauvegarde sur le même disque ne
   protège que de vos erreurs, pas d'une panne ni d'un vol.
3. **Vérifiez qu'une sauvegarde s'ouvre**, avant d'en avoir besoin. Une
   sauvegarde jamais relue n'est qu'une intention :

   ```powershell
   sidvault list --coffre D:\sauvegardes\vault-20260817.svault --fichier-cle E:\vault.keyfile
   ```

   Désigner un autre coffre écarte le mode agent : le mot de passe maître est
   redemandé, ce qui est précisément ce que l'on veut vérifier.

Le coffre sauvegardé reste chiffré : le déposer sur un support que vous ne
contrôlez pas ne révèle rien sans le mot de passe maître **et** le fichier-clé.
C'est le sens du format documenté dans
[`format-svault.md`](format-svault.md) : vos données restent lisibles par le
lecteur de référence [`reference-reader.py`](reference-reader.py) même si ce
logiciel disparaît.

## Restaurer, ou passer sur une autre machine

Copiez `vault.svault` et `vault.keyfile` dans `%LOCALAPPDATA%\SidVault\` de la
nouvelle machine, puis installez SidVault normalement — l'installeur `.exe`
ou les sources, peu importe : aucun des deux ne touche à ce dossier. Le
fichier-clé est **obligatoire** au premier accès depuis une machine ou un
profil nouveau (`docs/design.md` §7.2) : c'est voulu, et c'est pourquoi il
doit exister ailleurs que sur la machine qu'il déverrouille.
