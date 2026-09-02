# Installeur `.exe` — rapport de jalon

**Date :** 2026-09-02
**Spec :** `docs/conception/specs/2026-09-01-installeur-exe-design.md`
**Plan :** `docs/conception/plans/2026-09-01-installeur-exe.md`
**Branche :** `worktree-installeur-exe`, 20 commits depuis `753a989`

Ce que le jalon livre est décrit par la spec ; ce document consigne ce qui n'est
pas dans le code : les arbitrages pris en cours de route, ce qui a été
délibérément différé, et ce qui reste à vérifier par une personne.

## Ce qui n'a pas pu être vérifié, et qui reste dû

- **`packaging/sidvault.iss` n'a jamais été compilé.** Inno Setup est absent de
  la machine de développement et préinstallé sur les exécuteurs GitHub. Sa
  syntaxe a été relue trois fois, jamais exécutée. La première compilation
  réelle doit passer par `workflow_dispatch`, **pas par un tag** : un tag rejeté
  après coup est une release à supprimer.
- **Aucune installation réelle n'a eu lieu.** Le passage sur machine propre
  reste entier : installer, `sidvault --version` depuis un terminal neuf,
  l'agent après une ouverture de session, charger l'extension, la déclarer par
  UAC, diagnostic vert, un remplissage réel, puis désinstaller et vérifier que
  le coffre est toujours là.
- **Le chemin d'élévation n'est couvert par aucun test.** Aucun test ne peut
  faire apparaître une invite UAC. Seul le contrôle préalable est exercé.
- **Les liens de téléchargement supposent un dépôt public.** Toute la
  documentation pointe vers `releases/latest` ; si le dépôt est encore privé,
  rien de tout cela ne fonctionne pour l'inconnu à qui c'est écrit.

## Arbitrages pris pendant l'implémentation

Chacun s'écartait du plan ou le corrigeait.

1. **Le nom du manifeste est épinglé à son littéral dans chacun de ses trois
   foyers** (`sidvault-cli`, `sidvault-ui`, le `.iss`) par un test dans chacun,
   plutôt que partagé — `sidvault-ui` ne doit pas dépendre de `sidvault-cli`
   (`docs/design.md` §3).
2. **La validation d'identifiant est dupliquée** entre le CLI et la fenêtre,
   pour la même frontière. La copie de la fenêtre ne décide de rien : elle
   évite une invite UAC sur une faute de frappe.
3. **Trois codes de sortie** attribués : 9 (famille « saisie invalide »),
   1 (fourre-tout fichier/E-S), 12 (neuf — un préalable manquant ne rejoint
   aucune famille existante).
4. **Le garde-fou de version du plan était cassé** : il lisait une ligne
   `version` que la racine `Cargo.toml` ne porte pas. Il lit maintenant
   `sidvault-cli` et vérifie que les quatre crates publiés s'accordent.
5. **`RetirerDuPath` du plan corrompait une entrée voisine** partageant le
   préfixe du répertoire d'installation. Ancré des deux côtés.
6. **Un contrôle `executable.exists()` a été ajouté hors plan** :
   `ShellExecuteExW` avec `runas` rend `ERROR_CANCELLED` aussi bien pour une
   invite UAC refusée que pour une cible absente. Sans lui, une installation
   cassée annonçait « annulé, rien n'a été modifié ».
7. **Les notes de release surpromettaient sur la reproductibilité.** Elles
   disent maintenant ce que `docs/reproducible-builds.md` mesure réellement.
8. **`RUSTFLAGS` effaçait `/Brepro`.** Les sources de drapeaux de Cargo sont
   mutuellement exclusives : poser `RUSTFLAGS` fait ignorer
   `target.<triple>.rustflags`. Les binaires publiés n'auraient pas été
   reproductibles pendant que la page affirmait qu'ils l'étaient. Corrigé, et
   gardé par un test.
9. **Les entrées `[Run]` s'exécutent avant `ssPostInstall`**, contrairement à ce
   qu'affirmait un commentaire. L'agent démarrait donc avant l'écriture des
   manifestes — mode développement à l'installation neuve, refus silencieux de
   tous les clients à chaque mise à jour. Le lancement a quitté `[Run]` pour la
   fin de `ssPostInstall`, par `ExecAsOriginalUser`.

## Simplifications assumées

- **Pas de sous-commande pour retirer une origine.** `--remplacer` repart d'une
  liste vide, ce qui couvre la révocation.
- **`RetirerDuPath` compare la casse** là où `PathContient` non — le quatrième
  paramètre de `StringChangeEx` est `SupportDBCS`, pas la sensibilité à la
  casse. Inatteignable pour une paire installation/désinstallation issue du
  même `{app}` ; le résidu serait une entrée de PATH morte.
- **`cargo build --release` construit tout le workspace**, donc aussi le client
  de test, jamais publié. Du temps perdu, aucun risque : `[Files]` nomme les
  quatre binaires explicitement.
- **Le diagnostic lit la ruche utilisateur puis la ruche machine** ; la
  réparation, elle, continue d'écrire la ruche utilisateur. La divergence est
  voulue et documentée (spec §4.3).
- **Deux tests n'exercent pas de comportement** (`les_deux_ruches_se_nomment_distinctement`,
  `les_noms_et_classes_du_mode_installe_sont_epingles`) : ce sont des ancres
  inter-crates, pas des tests de comportement. Conservés à ce titre.

## Ce qui a été délibérément laissé de côté

Pas de mise à jour automatique, pas de télémétrie, pas de `.msi`, pas de
version portable, pas de publication de l'extension sur le Chrome Web Store.
Les raisons sont dans la spec §3.
