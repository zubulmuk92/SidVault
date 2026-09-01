# SidVault — Installeur `.exe` publiable dans les releases GitHub

**Date :** 2026-09-01
**Statut :** approuvé, prêt pour le plan d'implémentation
**Portée :** empaquetage et publication (`packaging/`, `.github/workflows/release.yml`), une sous-commande nouvelle dans `sidvault-cli`, un bouton nouveau dans `sidvault-ui`. Aucun changement de protocole, aucun changement du format `.svault`, aucun changement dans l'extension.

## 1. Contexte

L'installation se fait aujourd'hui par `scripts/install.ps1` (39 Ko) et se défait par `scripts/uninstall.ps1`. Ce chemin suppose un dépôt cloné et une chaîne Rust : il appelle `cargo build --release`, sauf si on lui passe `-SkipBuild`. Il ne convient donc pas à quelqu'un qui télécharge un fichier depuis GitHub.

Trois propriétés du dépôt cadrent ce jalon plus que n'importe quelle préférence d'outillage :

- **L'installation exige les droits administrateur, et ce n'est pas négociable.** L'agent n'accorde sa confiance qu'aux binaires situés sous sa propre racine, par empreinte SHA-256 (`crates/sidvault-agent/src/manifest.rs`). Tant que le préfixe restait inscriptible par l'utilisateur, n'importe quel programme du même compte pouvait y déposer un faux client — un test d'intrusion l'a prouvé avec un mot de passe réellement exfiltré. `%ProgramFiles%` restaure la garantie. `docs/design.md` §5.2 laissait l'arbitrage ouvert ; `install.ps1` l'a tranché, et cet installeur suit.
- **Les builds sont reproductibles, et c'est vérifié.** `.cargo/config.toml` passe `/Brepro` au lieur ; `docs/reproducible-builds.md` publie trois empreintes identiques obtenues depuis des répertoires et des chemins absolus différents.
- **L'identifiant de l'extension n'existe pas avant l'installation.** L'extension est chargée non empaquetée, et son identifiant est dérivé du chemin : il change à chaque rechargement (`docs/extension.md` §2). `extension/tests/manifeste.test.js` interdit d'ailleurs `key` et `update_url`, donc l'extension n'a aucune identité de boutique, délibérément.

Ce qui manque, et que ce jalon apporte : un artefact téléchargeable, une entrée dans « Applications et fonctionnalités » (`install.ps1` n'en crée aucune), et un chemin de publication que quelqu'un d'autre puisse auditer.

### 1.1 Décisions prises avant ce document

Quatre arbitrages ont été tranchés avec l'utilisateur pendant la conception, et le reste du document en découle :

1. **Portée** : le bureau complet (CLI, agent, fenêtre, relais) plus le dossier de l'extension. La déclaration de l'extension se fait après coup, à la demande.
2. **Pas de signature de code.** La confiance repose sur la vérifiabilité — builds reproductibles, empreintes publiées, artefact construit publiquement — et non sur un tiers. C'est cohérent avec la thèse du projet, et l'avertissement SmartScreen « Éditeur inconnu » est assumé et documenté.
3. **La CI construit l'artefact publié**, sur un tag. Sans signature, c'est ce qui remplace la confiance en l'éditeur : le workflow est lisible par tous et rejouable depuis le même commit.
4. **Inno Setup**, et non WiX, ni NSIS, ni le bundler de Tauri, ni une archive auto-extractible qui lancerait `install.ps1`. Cette dernière a été écartée pour une raison qui vaut d'être écrite : un `.exe` non signé qui déballe un script dans un dossier temporaire pour l'exécuter est la signature comportementale d'un logiciel malveillant, et c'est le pire des choix pour un gestionnaire de mots de passe non signé.

## 2. Ce que ce jalon livre

- `packaging/sidvault.iss` : un script Inno Setup produisant `SidVault-<version>-installeur.exe`, qui installe sous `%ProgramFiles%\SidVault`, pose le PATH, inscrit l'agent au démarrage, écrit le manifeste d'hôte natif avec une liste d'origines vide, et fournit une entrée de désinstallation.
- `.github/workflows/release.yml` : déclenché par un tag `v*` et par `workflow_dispatch`, il rejoue la vérification, construit, empaquette, calcule les empreintes et crée la release.
- Trois artefacts par release : l'installeur, une archive des quatre binaires nus, et `SHA256SUMS.txt` couvrant l'installeur **et** chaque binaire séparément.
- `sidvault declarer-extension <identifiant>` : sous-commande nouvelle, exigeant l'élévation, qui fusionne une origine d'extension dans `allowed_origins` du manifeste installé.
- Dans `sidvault-ui`, Paramètres : un champ et un bouton « Déclarer l'extension » qui lance cette sous-commande **avec élévation** (invite UAC), puis relance le diagnostic pour montrer le résultat.
- La documentation d'installation réécrite pour l'utilisateur qui télécharge un `.exe`, l'ancien chemin restant documenté comme celui des développeurs.

## 3. Ce que ce jalon ne fait pas

- **Aucune mise à jour automatique.** Pas de vérification de version au démarrage, pas de téléchargement en arrière-plan. Un programme qui se met à jour tout seul est un programme qui exécute du code venu du réseau, et ce projet promet zéro appel réseau.
- **Aucune télémétrie**, aucun compteur d'installations.
- **Pas de `.msi`**, pas de déploiement par stratégie de groupe, pas de version portable.
- **L'extension ne part pas sur le Chrome Web Store.** Elle reste chargée non empaquetée, et son identifiant reste déclaré à la main. C'est ce qui rend la sous-commande nécessaire.
- **Pas de choix de composants** dans l'installeur, ni de page de sélection du répertoire — voir §4.3 pour la raison, qui est une propriété de sécurité et non une simplification.
- **Pas de sous-commande pour retirer une origine.** `--remplacer` repart d'une liste vide, ce qui couvre la révocation d'un identifiant compromis ou périmé ; une suppression sélective serait une commodité, pas une capacité manquante.
- **`install.ps1` et `uninstall.ps1` ne sont ni supprimés ni réécrits.** Ils restent le chemin des développeurs qui construisent depuis les sources.

## 4. Architecture

### 4.1 Ce que l'installeur pose, et où

```
%ProgramFiles%\SidVault\
  sidvault.exe
  sidvault-agent.exe
  sidvault-ui.exe
  sidvault-proxy.exe
  ch.sidvault.proxy.json      <- manifeste d'hôte natif, allowed_origins vide
  LICENSE
  extension\                  <- le dossier à charger dans chrome://extensions
  unins000.exe                <- posé par Inno Setup
```

Le dossier `extension\` est embarqué pour que l'utilisateur n'ait pas à cloner le dépôt. Le charger depuis un répertoire en lecture seule ne pose aucun problème au navigateur.

**Jamais touché : `%LOCALAPPDATA%\SidVault\`.** Le coffre, son fichier-clé et ses sauvegardes vivent là. L'installeur ne crée pas de coffre, ne le déplace pas, ne le lit pas. `sidvault init` s'en charge, sur décision de l'utilisateur (`docs/design.md` §7.5).

### 4.2 Le manifeste part avec une liste d'origines vide

L'installeur écrit `ch.sidvault.proxy.json` avec `allowed_origins: []`. C'est la direction sûre, et c'est déjà la règle qu'`install.ps1` applique et documente : une liste vide refuse tout, là où une liste permissive laisserait passer n'importe quelle extension. Le relais refusera donc tout appel jusqu'à la première déclaration — et le diagnostic de `sidvault-ui` le dit déjà en propres termes (« Le manifeste ne liste aucune extension : le relais refusera tout appel »).

### 4.3 PATH machine et démarrage « Tous les utilisateurs » — un piège d'`install.ps1` que l'installeur ne reproduit pas

`install.ps1` exige l'élévation **et** écrit dans `HKCU:\Environment` ainsi que dans le dossier Démarrage de l'utilisateur. Sur une machine où le compte courant est administrateur — le cas de son auteur — `HKCU` reste le bon. Mais lorsqu'un utilisateur standard élève avec les identifiants d'un compte administrateur, `HKCU` devient la ruche de **l'administrateur** : l'installation configure alors le mauvais compte, silencieusement. Un installeur distribué publiquement ne peut pas porter ce défaut.

L'installeur adopte donc le modèle cohérent avec une installation sous `%ProgramFiles%` :

- **PATH machine** (`HKLM`), pas PATH utilisateur, avec `ChangesEnvironment=yes` pour que Windows diffuse le changement sans redémarrage de session.
- **Raccourci de l'agent dans le dossier Démarrage commun** (`{commonstartup}`).

Ce second point est correct et non approximatif : le tube nommé de l'agent est nommé d'après le SID de l'utilisateur (`docs/j2a-spec.md` §4.1) et le coffre vit dans `%LOCALAPPDATA%`. Chaque utilisateur qui ouvre une session obtient donc **son** agent, servant **son** coffre. Un raccourci commun est exactement la bonne sémantique, pas un raccourci grossier.

**Pas de page de sélection du répertoire.** Le répertoire est fixé à `{autopf}\SidVault`. Laisser l'utilisateur choisir un dossier inscriptible par son propre compte annulerait la garantie que §1 décrit, sans qu'aucun avertissement d'installeur ne soit lu. `install.ps1 -Prefix` reste disponible pour qui veut essayer ailleurs en connaissance de cause, ce qui est la bonne place pour cette liberté : le chemin des développeurs.

### 4.4 Désinstallation

Inno Setup fournit l'entrée dans « Applications et fonctionnalités » et le désinstalleur, ce qui n'existe pas aujourd'hui. Le désinstalleur doit, dans cet ordre : arrêter l'agent de la session qui désinstalle, retirer le raccourci de démarrage, retirer l'entrée du PATH machine, supprimer les fichiers installés.

**L'agent tient son propre exécutable ouvert tant qu'il tourne**, et Windows refuse de supprimer un fichier image en cours d'exécution : l'arrêt n'est donc pas une politesse, c'est ce qui rend la suppression possible. Deux conséquences pour l'auteur du plan. L'arrêt doit être vérifié, pas seulement demandé — un désinstalleur qui poursuit sur un agent encore vivant laisse un répertoire à moitié vidé. Et l'agent d'une **autre** session ouverte sur la même machine reste hors de portée : dans ce cas la suppression échoue sur ce seul fichier, et il faut le dire à l'utilisateur (« fermez les autres sessions, ou redémarrez ») plutôt que de rendre un succès qui n'en est pas un.

Il **refuse de toucher au coffre**, et affiche son chemin à la fin pour que l'utilisateur en décide lui-même, délibérément — exactement ce que fait déjà `uninstall.ps1`, et pour la même raison : les supprimer détruirait irrémédiablement ses mots de passe.

**Résidu assumé et nommé :** les clés `HKCU` de native messaging sont écrites par `sidvault-ui` pour chaque utilisateur (`crates/sidvault-ui/src/registre.rs`). Un désinstalleur élevé ne peut pas les nettoyer proprement pour tous les comptes de la machine. L'effet résiduel est bénin — la clé pointe vers un fichier disparu, le navigateur ne trouve rien — et le diagnostic le nomme déjà : « La clé pointe vers …, mais ce fichier n'existe pas. » La documentation le mentionne plutôt que de le taire.

### 4.5 `sidvault declarer-extension <identifiant>`

Nouvelle sous-commande de `sidvault-cli`, en kebab-case français comme ses voisines (`change-mot-de-passe`, `lister-sauvegardes`).

- **Argument** : un identifiant nu ou une origine complète. La validation reprend celle d'`install.ps1` : après retrait d'un éventuel préfixe `chrome-extension://`, l'identifiant doit correspondre à `^[a-p]{32}$` — sensible à la casse, ce sont bien des minuscules. Le résultat normalisé est `chrome-extension://<identifiant>/`.
- **Option `--remplacer`** : repart d'une liste vide au lieu de fusionner. Sans elle, les origines déjà présentes sont **conservées** et la nouvelle s'y ajoute, dédupliquée — même sémantique qu'`install.ps1`, pour que déclarer une seconde extension ne casse pas la première.
- **Emplacement du manifeste** : le répertoire de l'exécutable courant, joint à `ch.sidvault.proxy.json`. C'est déjà la règle de `sidvault-ui` (`registre::chemin_manifeste`), et elle vaut ici pour la même raison : les binaires sont copiés ensemble par l'installeur.
- **Sans élévation** : refuse, avec une phrase qui dit quoi faire, et un code de sortie non nul. Elle ne tente pas l'écriture pour découvrir l'échec dans un message Win32.
- **Écriture atomique**, via `crates/sidvault-cli/src/atomic_write.rs` déjà présent : un manifeste tronqué par une écriture interrompue casserait la connexion du navigateur.

### 4.6 `sidvault-ui` : le bouton, et l'élévation

Dans Paramètres, à côté du diagnostic et de « Réparer la connexion navigateur » qui existent déjà : un champ pour l'identifiant et un bouton « Déclarer l'extension ».

Nouvelle commande Tauri qui lance `sidvault.exe declarer-extension <identifiant>` **avec élévation**, par `ShellExecuteExW` et le verbe `runas`, fenêtre masquée (`SW_HIDE`), puis attend la fin du processus (`SEE_MASK_NOCLOSEPROCESS`, `WaitForSingleObject`, `GetExitCodeProcess`). Le chemin de `sidvault.exe` est dérivé du répertoire de l'exécutable courant, jamais d'un `PATH` — la fenêtre ne doit pas élever ce que le `PATH` de l'utilisateur désigne.

Deux cas à distinguer dans la réponse, parce qu'ils ne veulent pas dire la même chose :

- **UAC refusé** (`ERROR_CANCELLED`, 1223) : ce n'est pas une panne, c'est une décision. Message neutre, pas une erreur rouge.
- **Code de sortie non nul** : la sous-commande a échoué ; son code est rapporté et le texte renvoie au diagnostic.

Après un succès, la fenêtre **relance le diagnostic** plutôt que d'afficher sa propre affirmation : c'est le même geste que l'utilisateur ferait pour vérifier, et il n'y a alors qu'une seule source de vérité sur l'état de l'installation.

La validation de l'identifiant est refaite côté CLI de toute façon ; la fenêtre peut la faire aussi pour éviter une invite UAC inutile sur une faute de frappe, mais ce n'est pas elle qui décide.

### 4.7 `release.yml`

Déclencheurs : `push` sur les tags `v*`, et `workflow_dispatch` — ce second déclencheur suit le motif déjà employé par les jobs de fuzzing du dépôt, pour pouvoir exercer le workflow sans taguer.

Étapes, sur `windows-latest` :

1. `checkout`, chaîne d'outils épinglée `1.97` comme dans `ci.yml`.
2. **Garde de version** : le tag doit correspondre à la version du workspace dans `Cargo.toml`. Un tag `v0.2.0` sur un workspace en `0.1.0` fait échouer le workflow ici, avant tout build. Un artefact dont le numéro mentirait sur son contenu est pire qu'une release manquante.
3. `cargo fmt --all --check`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo build --workspace --all-features`, `cargo test --workspace --all-features` — la même vérification que `ci.yml`, rejouée. Une release ne se construit pas sur du code non vérifié, même si `ci.yml` est déjà passé sur ce commit.
4. `cargo build --release` pour les quatre binaires publiés.
5. **Inno Setup** : `ISCC.exe packaging\sidvault.iss /DVersion=<version>`. Inno Setup 6.7.1 est **préinstallé** sur les images `windows-2022` et `windows-2025` — rien à télécharger, ce qui préserve la posture que le job `supply-chain` de `ci.yml` défend.
6. Archive des quatre binaires nus, puis `SHA256SUMS.txt` : l'installeur, l'archive, et chaque binaire séparément.
7. Création de la release avec ces artefacts et un corps de notes qui reprend §4.8.

### 4.8 Reproductibilité : ce qui est promis, et ce qui ne l'est pas

`docs/reproducible-builds.md` promet que le binaire publié corresponde au code publié. Ce jalon **ne peut pas étendre cette promesse à l'installeur** : Inno Setup incorpore un horodatage dans sa sortie, et le `.exe` produit ne sera donc pas identique octet pour octet d'une exécution à l'autre.

La promesse porte sur les binaires, c'est-à-dire sur ce qui s'exécute réellement, et le chemin de vérification est concret : recompiler depuis le tag, et comparer les empreintes des binaires à celles de `SHA256SUMS.txt`. C'est précisément pour rendre ce chemin praticable que l'archive des binaires nus est publiée à côté de l'installeur.

Les notes de release et `docs/reproducible-builds.md` doivent le dire en ces termes. Laisser croire que l'installeur est reproductible serait un mensonge que le premier vérificateur débusquerait, et il coûterait plus de crédit que la limite qu'il prétend cacher.

### 4.9 Ce qui empêche la divergence avec `install.ps1`

Les deux chemins d'installation coexistent et posent les mêmes choses. Une constante changée d'un seul côté produirait un installeur qui déclare le relais à la mauvaise clé de registre, ce qui échoue sans message clair.

Un test dans `sidvault-ui` (le crate qui possède déjà ces constantes) lit `packaging/sidvault.iss` et vérifie qu'il nomme les mêmes sous-clés de registre que `registre::SOUS_CLES` et le même nom de manifeste que `registre::NOM_MANIFESTE`. Il lit un fichier de texte et n'exécute rien ; il tourne dans le job `test` de `ci.yml`, sur `windows-latest`, où tourne déjà tout `cargo test`.

**Ce que ce test ne couvre pas, et ne doit pas couvrir.** Le PATH et le dossier Démarrage diffèrent **délibérément** entre les deux chemins — machine et « Tous les utilisateurs » pour l'installeur, utilisateur pour `install.ps1` (§4.3). Les faire converger par un test transformerait un choix raisonné en anomalie. Seul ce qui doit s'accorder est vérifié : les clés que le navigateur lit, et le nom du fichier qu'elles désignent.

## 5. Tests

- **Validation de l'identifiant d'extension** (`sidvault-cli`, unitaire) : identifiant nu accepté, origine complète acceptée et normalisée, 31 et 33 caractères refusés, une lettre hors `a`–`p` refusée, majuscules refusées, chaîne vide refusée.
- **Fusion des origines** (`sidvault-cli`, unitaire sur un manifeste temporaire) : une origine ajoutée à une liste vide, une seconde ajoutée sans perdre la première, une origine déjà présente non dupliquée, `--remplacer` qui repart d'une liste vide. Ces quatre cas sont la sémantique dont dépend « réinstaller ne casse pas une extension qui fonctionnait ».
- **Manifeste illisible ou absent** : la sous-commande échoue avec un code non nul et un message qui nomme le chemin attendu, et **n'écrit pas** un manifeste neuf par-dessus un fichier qu'elle n'a pas su lire — écraser une liste d'autorisation qu'on n'a pas comprise est le mauvais sens de l'erreur.
- **Accord `.iss` / `registre.rs`** (§4.9) : sous-clés et nom de manifeste identiques.
- **Refus sans élévation** : la sous-commande détecte l'absence d'élévation et sort non nulle sans tenter l'écriture. Testable par la fonction de détection isolée.
- **Désinstallation avec l'agent en cours** (manuel, §4.4) : lancer la désinstallation agent démarré, et vérifier qu'elle l'arrête puis vide bien le répertoire — pas qu'elle rende un succès en laissant `sidvault-agent.exe` derrière elle.
- **Ce que les tests ne prouvent pas, et qui se vérifie à la main** : l'installation réelle. À exercer sur une machine ou une VM propre — installation, `sidvault --version` depuis un terminal neuf (PATH), agent démarré après ouverture de session, extension chargée depuis `%ProgramFiles%\SidVault\extension`, déclaration par la fenêtre avec l'invite UAC, diagnostic entièrement vert, remplissage réel sur un site, puis désinstallation et vérification que le coffre est toujours là. Ce jalon touche à l'installation : aucun test automatisé ne remplace ce passage, et il doit être écrit dans le rapport.

## 6. Notes pour l'auteur du plan

- **Ordre suggéré** : la sous-commande CLI et ses tests d'abord (elle est autonome et vérifiable sans installeur), puis le `.iss` et son test d'accord, puis le bouton de `sidvault-ui` et l'élévation, puis `release.yml`, puis la documentation. Le workflow en dernier : c'est la pièce la plus pénible à mettre au point, et elle a besoin que tout le reste existe.
- **Le `.iss` ne peut pas être vérifié en CI Linux** au-delà du test d'accord textuel. Prévoir que la première exécution réelle passe par `workflow_dispatch`, pas par un tag — un tag rejoué est une release à supprimer.
- **`docs/installation.md` change de public.** Aujourd'hui il parle à quelqu'un qui a cloné le dépôt. Il doit d'abord parler à qui télécharge un `.exe`, et l'avertissement SmartScreen doit y être traité franchement : dire quoi cliquer, et pourquoi cet avertissement existe pour un logiciel non signé, sans le minimiser.
- **`README.md`** gagne un lien vers la dernière release, et perd l'implication que compiler soit le seul chemin.
- **Numérotation de version** : le workspace est en `0.1.0`. Le premier tag sera donc `v0.1.0`, sauf décision contraire de l'utilisateur. La garde de §4.7 rend cette correspondance vérifiable plutôt que coutumière.
