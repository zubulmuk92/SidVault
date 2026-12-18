<p align="center">
  <img src="logo.png" alt="SidVault" width="200">
</p>

<h1 align="center">SidVault</h1>

<p align="center"><a href="README.md">Read in English</a> · <strong>Français</strong></p>

<p align="center">
  <strong>Gestionnaire de mots de passe local pour Windows.</strong><br>
  Un coffre chiffré sur votre disque, sans serveur, sans compte, sans nuage.
</p>

<p align="center">
  <a href="LICENSE"><img alt="Licence GPL-3.0" src="https://img.shields.io/badge/licence-GPL--3.0-0d7a5f"></a>
  <img alt="Windows 10 et 11" src="https://img.shields.io/badge/plateforme-Windows%2010%20%7C%2011-2f6f8f">
  <img alt="Rust 1.97" src="https://img.shields.io/badge/Rust-1.97-a85a2e">
  <img alt="En développement" src="https://img.shields.io/badge/%C3%A9tat-en%20d%C3%A9veloppement-a24f6a">
  <a href="https://zubulmuk92.github.io/SidVault/"><img alt="Site" src="https://img.shields.io/badge/site-zubulmuk92.github.io-4f5fb0"></a>
</p>

<p align="center">
  <img src="docs/captures/application.png" alt="La fenêtre de bureau de SidVault : liste des comptes, fiche avec code à usage unique" width="640">
  &nbsp;
  <img src="docs/captures/extension.png" alt="L'extension navigateur : comptes du site ouvert et code à usage unique" width="200">
</p>

Gestionnaire de mots de passe local pour Windows. Le coffre est un fichier
unique sur votre disque, chiffré de bout en bout. Aucun serveur, aucun compte,
et aucun code de ce projet n'ouvre de connexion réseau — avec une réserve sur
la fenêtre graphique, énoncée plus bas.

**En bref**

- **Chiffrement sérieux** : XChaCha20-Poly1305, clé dérivée par Argon2id,
  mot de passe maître et fichier-clé, format documenté et relisible sans ce
  logiciel.
- **Tout reste sur la machine** : un fichier, des sauvegardes horodatées, une
  restauration en deux clics depuis l'application.
- **Windows Hello** : déverrouillage par empreinte, visage ou PIN, le mot de
  passe restant toujours accepté.
- **Extension pour Chrome, Edge et Opera** : remplissage sur geste explicite
  uniquement, origine vérifiée à l'exact, codes à usage unique, générateur,
  connexions en deux étapes.
- **Aucun secret dans un moteur de rendu web** : le mot de passe maître se
  tape dans une fenêtre native de l'agent, jamais dans la page.
- **Libre** : GPL-3.0, sans télémétrie, sans compte.

**Sommaire** :
[Pourquoi](#pourquoi) ·
[Ce qui fonctionne](#ce-qui-fonctionne-aujourdhui) ·
[Conception cryptographique](#conception-cryptographique) ·
[Modèle de menace](#ce-contre-quoi-sidvault-protège--et-ce-quil-ne-peut-pas-faire) ·
[Installer](#installer) ·
[Utiliser](#utiliser) ·
[Contribuer](#contribuer) ·
[Licence](#licence)

> ### État : en développement, pas encore audité
>
> Le format de fichier et le chiffrement sont figés et documentés, mais ce
> projet n'a reçu **aucun audit de sécurité externe** et n'a pas encore de
> version stable. Le format `.svault` peut encore changer d'une version à
> l'autre avant la 1.0.
>
> **N'en faites pas encore le dépôt unique de secrets que vous ne pouvez pas
> vous permettre de perdre.** Gardez une seconde copie ailleurs jusqu'à la
> 1.0.

## Pourquoi

Les gestionnaires de mots de passe grand public synchronisent votre coffre
sur l'infrastructure de leur éditeur. Le chiffrement y est généralement
sérieux, mais vous dépendez d'un tiers pour la disponibilité, la durée de vie
du service et l'intégrité du client qu'il vous livre.

SidVault fait le pari inverse : le coffre ne quitte jamais la machine, le
format est entièrement documenté ([`docs/format-svault.md`](docs/format-svault.md)),
et un lecteur de référence indépendant en Python
([`docs/reference-reader.py`](docs/reference-reader.py)) permet de récupérer
vos données sans ce logiciel. Si ce projet disparaît, vos mots de passe
restent lisibles.

## Ce qui fonctionne aujourd'hui

Un exécutable en ligne de commande, `sidvault` :

| Commande | Rôle |
|---|---|
| `init` | Crée un coffre et son fichier-clé |
| `change-mot-de-passe` | Change le mot de passe maître, et recalibre Argon2id au passage |
| `renouveler-cle-de-recuperation` | Tire une nouvelle clé de récupération et remplace un kit perdu |
| `reinitialiser-mot-de-passe` | Remplace un mot de passe maître **perdu**, avec la clé de récupération |
| `lister-sauvegardes` / `restaurer-sauvegarde` | Consulte et restaure une sauvegarde horodatée |
| `list` | Liste les entrées — titres, identifiants, dossiers, jamais un secret |
| `show` | Affiche une entrée ; le mot de passe part au presse-papiers |
| `add` / `edit` / `remove` | Gère les entrées |
| `generate` | Mot de passe aléatoire ou phrase de passe (liste EFF) |
| `totp` | Code TOTP courant d'une entrée et ses secondes restantes |
| `verify-wallet-seed` | Vérifie qu'une phrase correspond à celle enregistrée, sans jamais l'afficher |
| `remplacer-graine` | Remplace la phrase d'un portefeuille en gardant l'ancienne dans son historique (`reveal-wallet-seed --ancienne 1` la retrouve) |
| `import` | Reprise depuis Bitwarden, 1Password, KeePass, Chrome/Edge, ou un CSV quelconque |

Et un **agent résident**, `sidvault-agent`, qui garde la clé du coffre en
mémoire : quand il tourne, le mot de passe maître est demandé une fois par
déverrouillage au lieu d'une fois par commande. Le CLI le détecte tout seul et
retombe sur son mode direct s'il est absent — en disant lequel des deux modes
a servi, jamais en silence.

Quelques commandes restent toujours en mode direct, et ce n'est pas un oubli.
`init` crée le coffre, ce que l'agent ne sait délibérément pas faire. Les deux
commandes de rotation exigent le mot de passe maître, qui n'a aucune raison de
traverser le pipe pour revenir là où il est déjà tapé.

L'agent sait désormais **relire** les paramètres d'un générateur TOTP existant
— nombre de chiffres, pas et fonction de condensation — et non plus seulement
sa graine. Éditer une telle entrée ne la dégrade donc plus aux valeurs
standard, ce qui aurait cassé un générateur importé d'une URI `otpauth://` à
huit chiffres ou en SHA-256. Ce message reste fermé à l'extension : une graine
TOTP est un second facteur, qu'on ne « change » qu'en se réinscrivant auprès du
service.

Conséquence côté navigateur, et c'est délibéré : l'extension **ne modifie pas**
une entrée existante. Le message de mise à jour remplace l'entrée entière, et
une extension qui ne peut pas relire une graine ne peut pas la préserver en la
réécrivant. Elle le dit et renvoie vers la fenêtre. Le relais ne transmet même
plus ce message, pour qu'une extension compromise n'ait pas cette capacité de
destruction.

Et une **fenêtre de bureau**, `sidvault-ui` : liste filtrable, révélation d'un
mot de passe sur clic explicite, code TOTP en direct avec son décompte,
création, édition et suppression, génération de mots de passe et de phrases de
passe, verrouillage immédiat, restauration d'une sauvegarde du coffre. Elle
revient d'elle-même à l'écran verrouillé quand l'agent se verrouille, en
effaçant ce qui était affiché.

La restauration est accessible depuis les Paramètres **et** depuis l'écran
d'accueil, puisqu'un coffre qui ne s'ouvre plus est justement le cas où on en a
besoin. Elle se confirme dans une boîte de dialogue Windows native, que la page
ne peut pas valider à votre place, verrouille l'agent avant d'écrire, et met le
coffre remplacé de côté : une restauration se défait par une autre.

Le déverrouillage par **Windows Hello** (empreinte, visage ou PIN) s'active
depuis les Paramètres. Le mot de passe maître reste toujours accepté, et
redevient obligatoire sept jours après le dernier déverrouillage par mot de
passe. Quiconque connaît votre PIN Windows peut alors ouvrir le coffre sur cette
machine : c'est le prix de la commodité, et la fenêtre le dit.

Elle ne comporte **aucun champ de mot de passe maître**, par construction :
elle s'appuie sur WebView2, et rien qui lie un moteur de rendu web n'a le droit
de porter ce secret. Quand le coffre est verrouillé, elle demande à l'agent
d'ouvrir sa propre fenêtre de déverrouillage, écrite en Win32 brut — le mot de
passe est saisi là, dans le processus qui détient déjà la clé.

Et un **kit de récupération**, présenté par `init` dans une fenêtre native au
moment où le coffre est créé : la clé de récupération en gros caractères à pas
fixe, le fichier-clé en code QR, l'identifiant du coffre, et sur la feuille
elle-même ce qu'elle ouvre et où la ranger. Il s'imprime depuis cette fenêtre,
par la boîte de dialogue d'impression de Windows : **aucun fichier
intermédiaire n'est écrit**, ni PDF ni image, parce qu'un tel fichier porterait
la clé en clair sur le disque dont la perte est justement ce contre quoi ce kit
existe.

Cette fenêtre est en Win32 brut, comme celle du déverrouillage, et pour la même
raison : ni la clé de récupération ni les octets du fichier-clé ne traversent un
moteur de rendu web, dans un sens comme dans l'autre. La clé de récupération
ouvre le coffre à elle seule — c'est le secret qu'il faut le moins laisser
approcher de WebView2.

Cette clé **ne peut pas être réaffichée plus tard** : le coffre n'en conserve
que le keyslot qu'elle ouvre, jamais la clé. Imprimez la feuille ou recopiez-la
avant de confirmer la création — c'est ce que la confirmation atteste.

Si vous la perdez, il n'y a donc rien à réafficher : il faut en tirer une
autre. C'est ce que fait `sidvault renouveler-cle-de-recuperation`, qui montre
le **nouveau** kit dans la même fenêtre native et demande la même confirmation
tapée avant d'écrire quoi que ce soit. L'ancienne clé cesse d'ouvrir le coffre
à l'instant où le fichier réécrit prend la place de l'actuel — dès la
confirmation, donc, et pas avant.

Une **icône de barre système**, portée par l'agent, qui dit d'un coup d'œil si
le coffre est verrouillé et offre de le déverrouiller, de le verrouiller ou
d'ouvrir la fenêtre. Elle réapparaît d'elle-même après un redémarrage de
l'Explorateur, qui emporte sinon toutes les icônes de la zone de notification.

Et une **extension pour Chrome, Edge et Opera**, avec son relais `sidvault-proxy` :
liste des entrées correspondant à l'onglet, remplissage sur geste explicite
seulement, et proposition d'enregistrer un identifiant à la soumission d'un
formulaire. Sa fenêtre affiche aussi le **code à usage unique** d'un compte avec
son compte à rebours, propose un **générateur** de mots de passe local et une
**recherche**. Dans les pages, une icône ancrée au champ suit les **connexions
en deux étapes** (Google, Microsoft) et retient le compte choisi à la première
étape.

Elle ne demande que **deux** permissions au sens du manifeste —
`nativeMessaging` et `activeTab` — mais déclare aussi un script de contenu
statique sur toutes les pages HTTPS, la portée que Chrome affiche à
l'installation comme un accès large aux sites visités : c'est la seule façon
d'observer une soumission de formulaire sans que l'utilisateur l'ait
annoncée par un clic. Le détail de ce qu'il fait — et surtout de ce qu'il ne
fait pas tant qu'aucun geste n'a eu lieu — est en
[`docs/extension.md`](docs/extension.md) §4. Elle n'a, elle non plus, aucun
champ de mot de passe maître. Elle ne peut pas
énumérer vos secrets : le message qui révèle une entrée lui est fermé. Un
remplissage passe par un message dédié auquel l'agent ne répond que si
l'origine de l'entrée correspond **exactement** à celle de la page, et il
refuse un formulaire situé dans une iframe d'origine tierce même quand cette
iframe correspond — c'est le cas où vous croyez confier vos identifiants au
site que vous voyez.

## Ce qui n'est pas encore livré

- **Le changement de mot de passe et le renouvellement du kit depuis la fenêtre
  ou l'extension** : les deux existent, mais en ligne de commande seulement.
  Changer le mot de passe maître exige de le détenir, ce qu'aucune surface
  adossée à un moteur de rendu web n'a le droit de faire.
- **La modification d'une entrée depuis l'extension** — voir plus haut : c'est
  un refus assumé, pas une fonctionnalité manquante.

Et une protection qui existe mais dont il faut connaître la portée : la fenêtre
de déverrouillage **limite les tentatives**. Cinq essais libres, puis une
attente qui double — 5 s, 10 s, 20 s… — plafonnée à une minute, remise à zéro
par un succès, et **jamais** un refus définitif : un plafond transformerait une
série de fautes de frappe en perte de données, sans personne à appeler. Le
compteur vit dans l'agent, donc refermer la fenêtre ne le remet pas à zéro.

Il n'est pas conservé au redémarrage de l'agent, et c'est un arbitrage : qui
peut redémarrer l'agent peut aussi bien supprimer un fichier d'état, donc le
persister coûterait une écriture disque par mot de passe erroné sans rien
garantir. Cette limite défend contre quelqu'un qui devine au clavier, pas
contre du code hostile tournant sous votre compte.

## Conception cryptographique

- **Dérivation de clé** : Argon2id, paramètres calibrés à l'installation sur
  votre machine (cible d'environ 1,5 s, budget mémoire déduit de la RAM
  disponible) et inscrits dans le fichier, pour qu'un coffre reste ouvrable
  sur une machine plus modeste.
- **Chiffrement** : XChaCha20-Poly1305. Le nonce de 192 bits autorise des
  nonces tirés au hasard sans risque de collision.
- **Fichier-clé** : mélangé à la dérivation comme paramètre `secret` d'Argon2id
  (le `K` de la RFC 9106), pas concaténé au mot de passe. Il est **obligatoire**
  au premier accès depuis une nouvelle machine ou un nouveau profil.
- **Keyslots** façon LUKS : la clé du coffre est tirée une seule fois, puis
  emballée séparément par chaque méthode de déverrouillage. Changer de mot de
  passe maître ne réchiffre pas le coffre.
- **Récupération** : une clé de récupération hors-ligne ouvre son propre
  keyslot, dérivé par HKDF-SHA256. C'est une redondance du secret, jamais une
  porte dérobée : rien ne permet d'ouvrir un coffre sans l'un de ses secrets.
- Chaque zone chiffrée est liée à son contexte par des données authentifiées
  supplémentaires, de sorte qu'un bloc valide déplacé ailleurs dans le fichier
  ne s'authentifie plus.

Le format complet, y compris chaque décalage d'octet et la construction exacte
des AAD, est spécifié dans [`docs/format-svault.md`](docs/format-svault.md).
Cette spécification a été validée en aveugle : une réimplémentation écrite à
partir du seul document, sans accès au code Rust ni au lecteur de référence,
déchiffre correctement un coffre d'exemple.

Les builds sont reproductibles : deux compilations du même commit produisent
la même empreinte SHA-256, y compris depuis deux copies du dépôt à des
chemins différents — vérifié, procédure et limites dans
[`docs/reproducible-builds.md`](docs/reproducible-builds.md).

## Ce contre quoi SidVault protège — et ce qu'il ne peut pas faire

Il vaut mieux savoir où s'arrête un outil de sécurité que le croire complet.

**Protège contre** le vol ou la perte de la machine : le coffre au repos est
inexploitable sans le mot de passe maître et le fichier-clé.

**Protège contre** le hameçonnage, dans la mesure où le remplissage sera lié à
l'origine du site plutôt qu'à son apparence. La décision est prise par l'agent,
jamais par l'extension : un site contrefait peut imiter l'apparence de votre
banque, il ne peut pas se faire passer pour son origine. Reste que cette défense
ne vaut que pour les identifiants que vous laissez SidVault remplir — elle ne
vous protège pas d'avoir tapé un mot de passe à la main sur la fausse page.

**Ne protège pas** contre un logiciel malveillant qui tourne déjà sous votre
compte pendant que le coffre est déverrouillé. Un code qui s'exécute avec vos
droits peut lire la mémoire de vos processus. Les mesures prévues (durée de vie
minimale des secrets en mémoire, verrouillage sur inactivité, exclusion de
l'historique du presse-papiers) relèvent la difficulté ; elles ne constituent
pas une frontière de sécurité.

**La fenêtre graphique n'atteint pas le zéro réseau**, et il vaut mieux le
lire ici que le découvrir dans un analyseur de trafic. Le CLI et l'agent
n'ouvrent aucune connexion : ils ne lient rien qui puisse en ouvrir une. La
fenêtre, elle, s'appuie sur WebView2, le moteur de rendu de Windows, et son
processus navigateur contacte une adresse Microsoft environ une seconde après
son démarrage. Ce n'est pas du code de ce projet, la page elle-même ne peut
rien atteindre — tous ses fichiers sont embarqués et sa politique de sécurité
de contenu interdit tout chargement distant — mais le processus est bien lancé
par l'application. Les drapeaux de désactivation de WebView2 ont été essayés
et ne suppriment pas ces connexions ; seule une stratégie WebView2 ou Edge
appliquée à la machine y parvient. **Si le zéro réseau absolu vous importe,
utilisez le CLI et n'installez pas la fenêtre.**

**Ne protège pas** contre un retour en arrière du fichier par un attaquant
local déterminé. Détecter la substitution d'un coffre par une de ses versions
antérieures exige un compteur monotone infalsifiable ; Windows 11 n'en expose
aucun aux droits d'un utilisateur standard. Un compteur de génération est
inscrit dans le fichier et détecte les retours en arrière accidentels — une
restauration de sauvegarde, une synchronisation malencontreuse — mais pas un
attaquant qui sait le remettre à jour. Cette limite est documentée plutôt que
promise.

**Une sauvegarde vaut les facteurs de son époque, et changer de mot de passe ne
la reverrouille pas.** Chaque copie dans `backups` porte le keyslot qui était
le sien quand elle a été écrite : elle s'ouvre donc encore avec le mot de passe
maître de ce moment-là, même après un `change-mot-de-passe`. C'est pourquoi la
rotation est **bornée** — dix copies, quatre-vingt-dix jours — plutôt que
laissée croître : cette borne est ce qui referme la fenêtre, et c'est une
propriété de sécurité avant d'être un choix de rangement. La commande de
changement de mot de passe le dit et donne le chemin ; elle ne supprime rien
d'elle-même, parce que l'instant qui suit une réécriture du coffre est
précisément celui où ces copies peuvent être la seule version intacte.

## Installer

### Depuis une release

Téléchargez `SidVault-<version>-installeur.exe` depuis la
[dernière release](https://github.com/zubulmuk92/SidVault/releases) et lancez-le,
sans compilation. La version actuelle, **0.1.0, est une pré-version** : non
auditée, lisez d'abord l'avertissement en tête de cette page.

Windows affichera **« Éditeur inconnu »** : l'installeur n'est pas signé, et ne
le sera pas. La confiance repose sur le fait que vous pouvez vérifier ce que vous
exécutez : chaque release publie l'empreinte SHA-256 de chaque fichier, et les
binaires sont reproductibles depuis le tag de la release. Le détail :
[`docs/installation.md`](docs/installation.md).

Windows affichera **« Éditeur inconnu »** : l'installeur n'est pas signé, et
ne le sera pas — la confiance repose sur le fait qu'il est construit
publiquement depuis un commit que vous pouvez lire et recompiler, pas sur un
certificat. Quoi cliquer, comment vérifier les empreintes publiées, et
comment déclarer l'extension une fois installée : voir
[`docs/installation.md`](docs/installation.md).

### Depuis les sources

Rust 1.97 (fixé par [`rust-toolchain.toml`](rust-toolchain.toml)) et Windows.

```bash
cargo build --release
```

L'exécutable atterrit dans `target/release/sidvault.exe`.

```bash
cargo test --workspace
```

**Avant de pousser**, une seule commande rejoue tout ce que faisait la CI
(désactivée) : formatage, `clippy`, compilation, tests Rust, tests de
l'extension et `cargo deny`. Elle s'arrête au premier échec et rend un code
non nul. `-SansDeny` saute la vérification des dépendances, qui a besoin du
réseau ; `-InstallerCrochet` la fait lancer par git avant chaque push.

```powershell
.\scripts\verifier.ps1
```

Pour l'installer, un script PowerShell, à lancer en administrateur : il copie
les quatre exécutables — le CLI, l'agent, la fenêtre et le relais de
l'extension — dans `%ProgramFiles%\SidVault`, y écrit un manifeste
d'empreintes SHA-256 des trois clients (`clients.manifest.toml`), ajoute ce
répertoire au `PATH` de l'utilisateur, fait démarrer l'agent à l'ouverture de
session, et déclare le relais auprès de Chrome et d'Edge. Les droits
administrateur ne servent qu'à écrire sous `%ProgramFiles%`, inscriptible aux
seuls administrateurs — c'est ce qui empêche un programme quelconque
tournant sous votre compte de se faire passer pour un client de confiance de
l'agent (en y déposant un faux binaire, ou en modifiant le manifeste
lui-même), un vecteur qu'un test d'intrusion mené sur ce projet a confirmé
exploitable avant ce changement.

Les quatre doivent vivre dans **le même répertoire** : l'agent n'accorde sa
confiance qu'aux binaires situés sous sa propre racine, et un relais installé
ailleurs se verrait fermer la connexion sans explication.

```powershell
.\scripts\install.ps1
```

Pour que le remplissage fonctionne, l'extension doit aussi être chargée non
empaquetée et son identifiant transmis au script — voir
[`docs/extension.md`](docs/extension.md). Sans cet identifiant, la liste
d'autorisation du relais reste **vide** : rien n'est relayé, ce qui est la
direction sûre.

```powershell
.\scripts\install.ps1 -ExtensionId <identifiant lu dans chrome://extensions>
```

Passez `-WhatIf` pour voir ce qu'il ferait sans qu'il le fasse.
`.\scripts\uninstall.ps1` défait tout cela et ne touche jamais au coffre.

Ce qui change exactement sur la machine, où vivent vos données et comment les
sauvegarder — pour les deux chemins d'installation :
[`docs/installation.md`](docs/installation.md).

## Utiliser

Créer le coffre. Il vit par défaut dans `%LOCALAPPDATA%\SidVault\vault.svault`,
avec ses sauvegardes dans le sous-dossier `backups` — dix au plus, et rien de
plus vieux que quatre-vingt-dix jours.

```bash
sidvault init
```

`init` écrit aussi le fichier-clé. **Copiez-le hors de cette machine** — sur
une clé USB rangée ailleurs, par exemple. Sans lui, aucun accès depuis une
autre machine.

Avant d'écrire quoi que ce soit, `init` fait apparaître le **kit de
récupération** dans une fenêtre à part et demande une confirmation tapée. Rien
n'est écrit sur disque tant qu'elle n'est pas donnée, et elle atteste que vous
détenez ce kit — imprimé, ou recopié à la main. Sans imprimante, sans papier, ou
si vous fermez la fenêtre sans rien recopier, `init` vous le dit en clair plutôt
que de laisser croire le contraire.

Ajouter une entrée en générant son mot de passe :

```bash
sidvault add --generer
```

Récupérer un mot de passe. Il part au presse-papiers, qui est exclu de
l'historique de Windows et de sa synchronisation cloud, puis effacé :

```bash
sidvault show github
```

Changer le mot de passe maître. Le coffre n'est pas rechiffré : seul son
keyslot mot de passe est réécrit, et ses paramètres Argon2id sont recalibrés
sur cette machine au passage — un coffre créé sur une machine plus modeste
récupère ainsi un coût de dérivation à la hauteur de celle qui l'ouvre
aujourd'hui. Le fichier-clé et la clé de récupération restent valables.

```bash
sidvault change-mot-de-passe
```

**Une chose à savoir, que cette commande vous dit aussi en clair : vos
sauvegardes existantes continuent de s'ouvrir avec l'ANCIEN mot de passe.**
Elles portent le keyslot d'avant l'opération, qui n'a été réécrit que dans le
fichier courant. Si vous avez changé de mot de passe parce que l'ancien avait
fui, ces copies sont donc autant de copies complètes de votre coffre derrière
le mot de passe qui a fui, dans `backups`.

SidVault ne les supprime pas et ne vous propose pas de le faire, délibérément :
elles sont peut-être la seule copie intacte si quelque chose clochait dans le
fichier tout juste réécrit, et les détruire à l'instant même de la réécriture
serait le plus mauvais moment imaginable. Supprimez-les vous-même quand vous
serez sûr du coffre réécrit — ou laissez-les partir d'elles-mêmes : la rotation
ne garde que les **dix** sauvegardes les plus récentes, et rien de plus vieux
que **quatre-vingt-dix jours**.

Remplacer un kit de récupération perdu :

```bash
sidvault renouveler-cle-de-recuperation
```

Les deux exigent le mot de passe maître actuel, et rien n'est écrit tant qu'il
n'a pas été accepté. Avant d'écrire, SidVault rouvre le fichier candidat avec
le **nouveau** facteur : un keyslot qui ne se rouvre pas n'est jamais mis en
place, et l'ancien coffre est de toute façon sauvegardé dans `backups`.

Reprendre un export d'un autre gestionnaire. Rien n'est écrit sans
`--appliquer` : par défaut la commande vous montre ce qu'elle ferait, et
nomme chaque ligne qu'elle a écartée avec son numéro.

```bash
sidvault import --format bitwarden export.json
```

Le fichier d'export contient tous vos mots de passe en clair. Supprimez-le
une fois l'import vérifié.

## Contribuer

Les contributions sont bienvenues : correctifs, tests, relecture de sécurité,
documentation. Le guide est dans [`CONTRIBUTING.fr.md`](CONTRIBUTING.fr.md) :
conventions du code, vérification avant de pousser, et les règles de sécurité
qu'aucune contribution ne doit affaiblir.

Une faille de sécurité ne se signale **pas** par une issue publique : voir
[`SECURITY.fr.md`](SECURITY.fr.md). Chacun respecte le
[code de conduite](CODE_OF_CONDUCT.fr.md).

## Licence

GNU General Public License, version 3 ou ultérieure. Le texte intégral est
dans [`LICENSE`](LICENSE).

```
Copyright (C) 2026 les contributeurs de SidVault

Ce programme est un logiciel libre : vous pouvez le redistribuer et le
modifier selon les termes de la GNU General Public License telle que publiée
par la Free Software Foundation, en version 3 de cette licence ou, à votre
choix, toute version ultérieure.

Ce programme est distribué dans l'espoir qu'il sera utile, mais SANS AUCUNE
GARANTIE, sans même la garantie implicite de QUALITÉ MARCHANDE ou
D'ADÉQUATION À UN USAGE PARTICULIER. Voyez la GNU General Public License
pour plus de détails.

Vous devriez avoir reçu une copie de la GNU General Public License avec ce
programme. Sinon, voyez <https://www.gnu.org/licenses/>.
```

Ce choix est délibéré pour un gestionnaire de mots de passe : la GPL oblige
quiconque distribue une version modifiée à en publier le code source. Une
variante fermée, éventuellement dotée d'une porte dérobée, ne peut donc pas
circuler légalement sous ce nom.
