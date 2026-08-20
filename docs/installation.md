# Installation, mise à jour, désinstallation

SidVault n'a pas d'installeur MSI et n'en aura pas tant qu'il n'est pas
audité : ce serait promettre une stabilité qu'il n'a pas. Ce qu'il a, c'est
deux scripts PowerShell qui font exactement ce que ferait un installeur, en
restant lisibles de bout en bout :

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
administrateurs ; c'est la seule chose que ces droits servent à faire. Rien
n'est écrit dans `HKEY_LOCAL_MACHINE`, le `PATH` modifié reste celui de
l'utilisateur, et le coffre — dans `%LOCALAPPDATA%`, jamais dans le
répertoire d'installation — n'a besoin d'aucun droit élevé. Et, comme le
reste du projet, **aucun appel réseau** — sauf celui que `cargo` fait pour
construire, si vous ne construisez pas séparément.

`scripts/uninstall.ps1` n'exige des droits administrateur que si le préfixe
visé est sous `%ProgramFiles%` — une installation antérieure sous
`%LOCALAPPDATA%\Programs\SidVault` (l'ancien emplacement par défaut) se
désinstalle sans droits élevés.

## Avant de commencer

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

## Installer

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

### Ce que l'installation change sur la machine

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

## Le démarrage automatique

L'agent résident garde la clé du coffre en mémoire pour que le mot de passe
maître ne soit pas redemandé à chaque commande. Il doit donc tourner, et
démarrer avec la session.

**Le mécanisme retenu est un raccourci dans le dossier Démarrage**, plutôt
qu'une clé de registre `Run` ou une tâche planifiée. Les trois font le même
travail sans droits administrateur ; celui-là est le seul que son propriétaire
puisse voir, vérifier et supprimer depuis l'Explorateur, sans éditeur de
registre ni planificateur de tâches. Pour un gestionnaire de mots de passe,
qu'un élément lancé à l'ouverture de session reste trouvable compte plus que
l'élégance du mécanisme : un démarrage automatique qu'on ne sait pas inspecter
est exactement ce qu'un logiciel malveillant cherche à imiter.

Pour le voir, ouvrez `shell:startup` :

```powershell
explorer.exe shell:startup
```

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

> Note de cohérence : `docs/design.md` §7.5 décrit une tâche planifiée au
> niveau utilisateur. Le raccourci de démarrage remplit la même exigence
> — démarrage à l'ouverture de session, sans droit administrateur — et lui
> ajoute l'auditabilité décrite ci-dessus. La divergence est délibérée.

## Mettre à jour

Reconstruire et relancer le même script, depuis un PowerShell élevé comme à
la première installation :

```powershell
.\scripts\install.ps1
```

Il arrête l'agent lancé depuis le préfixe (Windows verrouille l'image d'un
exécutable en cours d'exécution), remplace les fichiers, et laisse le `PATH`
et le raccourci en place puisqu'ils y sont déjà. Un agent qui tourne depuis un
**autre** répertoire — `target\release\` pendant le développement, par
exemple — est signalé et laissé tranquille.

Il n'y a **aucune mise à jour automatique** : l'engagement de zéro appel
réseau ne souffre pas d'exception, pas même pour un contrôle de version.

Rappel de l'état du projet : le format `.svault` peut encore changer avant la
1.0. Sauvegardez avant de mettre à jour.

## Désinstaller

```powershell
.\scripts\uninstall.ps1
```

Droits administrateur requis pour l'emplacement par défaut
(`%ProgramFiles%\SidVault`) ; pas pour une installation antérieure sous
`%LOCALAPPDATA%\Programs\SidVault`, désinstallée avec `-Prefix`.

Le script arrête l'agent, supprime le raccourci de démarrage, retire les deux
clés de registre qui déclarent le relais auprès de Chrome et d'Edge, retire
l'entrée du `PATH` utilisateur et efface le répertoire d'installation — y
compris le manifeste d'hôte natif qu'il contient. Comme l'installeur, il
accepte `-Prefix` et `-WhatIf`.

Ce qu'il ne peut pas défaire pour vous : **l'extension reste chargée dans votre
navigateur**. Retirez-la depuis `chrome://extensions` ou `edge://extensions`.
Elle est inoffensive une fois le relais parti — elle n'a plus rien à qui
parler — mais elle continuera d'apparaître dans votre barre d'outils.

**Il ne supprime pas le coffre, et aucune de ses options ne le supprime.** Il
affiche son chemin et ce qu'il contient, puis s'arrête là. Un préfixe qui
désignerait le dossier du coffre, le contiendrait ou s'y trouverait est refusé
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

Dans `%LOCALAPPDATA%\SidVault\`, jamais dans le répertoire d'installation.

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
nouvelle machine, puis installez SidVault normalement. Le fichier-clé est
**obligatoire** au premier accès depuis une machine ou un profil nouveau
(`docs/design.md` §7.2) : c'est voulu, et c'est pourquoi il doit exister
ailleurs que sur la machine qu'il déverrouille.
