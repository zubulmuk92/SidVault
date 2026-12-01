# Contribuer à SidVault

[Read in English](CONTRIBUTING.md) · **Français**

Merci de vouloir aider. SidVault est un gestionnaire de mots de passe : une
erreur s'y paie en secrets exposés, pas en un affichage de travers. Ce guide
dit comment travailler sur le projet, et surtout ce qu'aucune contribution ne
doit affaiblir.

**Une faille de sécurité ne se signale pas ici** : suivez
[`SECURITY.fr.md`](SECURITY.fr.md), en privé. Chacun respecte le
[code de conduite](CODE_OF_CONDUCT.fr.md).

## Avant de commencer

- **Pour un petit correctif** (faute, test, bogue évident), ouvrez directement
  une pull request.
- **Pour un changement plus large**, ouvrez d'abord une issue qui décrit le
  besoin. Une fonctionnalité qui touche à la sécurité, au format du coffre ou
  au protocole entre composants se discute avant de s'écrire.

## Mettre en place

Il faut Windows 10 ou 11, Rust (la version est fixée par
[`rust-toolchain.toml`](rust-toolchain.toml) et s'installe toute seule avec
`rustup`) et Node.js pour les tests de l'extension.

```powershell
git clone https://github.com/zubulmuk92/SidVault.git
cd SidVault
cargo build --workspace --all-features
```

L'extension n'a aucune étape de compilation : elle se charge non empaquetée
depuis le dossier `extension/` (voir [`docs/extension.md`](docs/extension.md)).

## Vérifier avant de pousser

Une seule commande rejoue tout ce que vérifiait la CI : formatage, `clippy`,
compilation, tests Rust, tests de l'extension et `cargo deny`.

```powershell
.\scripts\verifier.ps1
```

Pour qu'elle se lance d'elle-même avant chaque `git push` :

```powershell
.\scripts\verifier.ps1 -InstallerCrochet
```

Une pull request doit passer cette vérification en entier.

## Conventions

- **Français partout** : identifiants, commentaires, messages, documentation.
  Le projet est écrit ainsi de bout en bout ; un mélange rend le code plus
  difficile à lire, pas plus facile.
- **Un commentaire dit pourquoi**, jamais ce que le code fait déjà. Quand un
  choix écarte une solution plus simple ou plus évidente, le commentaire dit
  laquelle et pourquoi.
- **Une logique non triviale arrive avec son test**, et ce test doit échouer
  si la logique est retirée. Un correctif de bogue arrive avec le test qui le
  reproduisait.
- **Changements ciblés** : une pull request fait une chose. Le reformatage ou
  le renommage d'un fichier entier se fait à part.
- **Messages de commit** au format `type(portée): message`, en français, au
  présent : `feat(extension): …`, `fix(agent): …`, `docs: …`, `test: …`,
  `chore: …`. Le corps explique le pourquoi.
- **Documentation à jour** : un comportement qui change se reflète dans
  `docs/` et, si besoin, dans le `README.md`.

## Les gros changements

Les jalons importants suivent un chemin écrit, rangé dans
[`docs/conception/`](docs/conception/) :

1. une **spécification** (`specs/`) : le besoin, les options, le choix et ses
   compromis de sécurité ;
2. un **plan** (`plans/`) : les étapes, fichier par fichier ;
3. l'implémentation ;
4. un **rapport** (`rapports/`) : ce qui a été fait, les écarts au plan, et ce
   qui reste non vérifié.

Les documents existants sont de bons modèles.

## Règles de sécurité non négociables

Ces règles sont la raison d'être de l'architecture. Une contribution qui en
affaiblit une sera refusée, même si elle simplifie le code.

- **Aucun secret maître dans un moteur de rendu web.** Le mot de passe maître,
  le fichier-clé et la clé de récupération ne traversent jamais la fenêtre de
  bureau (WebView2) ni l'extension. Ils se saisissent dans les fenêtres natives
  de l'agent ou du CLI ([`docs/design.md`](docs/design.md) §5.2 et §7.1).
- **Les classes de confiance tiennent.** Chaque client de l'agent a une classe
  (`Terminal`, `Renderer`, `Browser`) et l'agent décide seul de ce qu'elle a
  le droit de demander (`crates/sidvault-proto/src/policy.rs`). Élargir un
  droit se justifie dans la conception, pas dans un commit.
- **L'extension ne remplit que sur un geste explicite**, et seulement si
  l'origine de l'entrée correspond **exactement** à celle de la page. Rien ne
  se remplit au chargement ni au survol.
- **Aucun oracle.** Rien de ce qu'une page peut observer ne doit dépendre d'un
  secret du coffre (voir l'exemple écarté dans
  [`docs/extension.md`](docs/extension.md), « Création, entrée déjà connue »).
- **Aucune connexion réseau** depuis le code du projet, et aucune ressource
  distante dans les interfaces (polices, images, scripts).
- **Aucun secret dans les journaux**, ni dans la console de l'extension.
- **Une dépendance de plus se justifie.** Préférez la bibliothèque standard ou
  ce qui est déjà là ; toute nouvelle dépendance doit passer `cargo deny`.
- **Le format du coffre** ([`docs/format-svault.md`](docs/format-svault.md))
  ne change pas sans mise à jour du lecteur de référence
  ([`docs/reference-reader.py`](docs/reference-reader.py)).

## Pull request

Une bonne pull request :

- explique le **pourquoi** et ce qui a été vérifié, y compris à la main ;
- dit ce qui **n'a pas** pu être vérifié ;
- passe `.\scripts\verifier.ps1` ;
- touche le moins de fichiers possible.

## Licence

En contribuant, vous acceptez que votre contribution soit publiée sous la
[GNU General Public License, version 3 ou ultérieure](LICENSE), comme le reste
du projet.
