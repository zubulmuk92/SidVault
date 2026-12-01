# Signaler une vulnérabilité

[Read in English](SECURITY.md) · **Français**

Merci de le faire **en privé d'abord**. Les utilisateurs d'un gestionnaire de
mots de passe ne peuvent pas se protéger d'une faille publiée avant son
correctif : ouvrir une issue publique les expose sans leur donner de recours.

Utilisez le signalement privé de GitHub :
**Security → Report a vulnerability**, sur
<https://github.com/zubulmuk92/SidVault/security/advisories/new>.

Ce canal ne demande aucune adresse de courriel et ne rend rien public tant que
le rapporteur et le mainteneur n'en sont pas convenus.

Ce projet n'a **aucun budget de prime**, et une seule personne l'entretient.
Attendez-vous à des délais de réponse de bénévole, pas d'entreprise. Dites-le
si vous prévoyez de publier à une date donnée : mieux vaut le savoir tôt que le
découvrir.

## Ce qui aide un rapport

- La version : `sidvault --version`, ou le hachage de commit si vous avez
  compilé vous-même.
- Quel composant : `sidvault` (CLI), `sidvault-agent`, `sidvault-ui`,
  `sidvault-proxy`, l'extension navigateur, ou le format de fichier lui-même.
- Ce qu'un attaquant obtient, et ce qu'il doit déjà posséder pour y arriver.
  Cette seconde moitié est celle qui décide de la gravité.
- De quoi reproduire. Un coffre d'exemple est utile — **mais créez-en un
  jetable**, jamais le vôtre : n'envoyez pas un fichier qui contient vos
  propres mots de passe.

## Ce qui est dans le périmètre

- Récupérer du contenu de coffre sans posséder un de ses secrets.
- Faire remplir un identifiant sur une origine qui n'est pas celle de l'entrée
  — c'est la défense anti-hameçonnage, et c'est le cœur du sujet.
- Faire sortir un secret vers un composant qui n'a pas le droit de le porter :
  le mot de passe maître, les octets du fichier-clé ou la clé de récupération
  atteignant un moteur de rendu web ; une graine TOTP atteignant l'extension.
- Un secret écrit sur le disque, dans un journal, dans un message d'erreur,
  dans un titre de fenêtre, dans une ligne de commande ou dans un nom de
  travail d'impression.
- Une panique, un blocage ou une allocation démesurée provoqués par une entrée
  malformée. L'agent compile en `panic = "abort"` : une panique en servant un
  client tue le processus qui détient la clé du coffre.
- Une perte de données : un coffre rendu inouvrable, un keyslot corrompu, un
  générateur TOTP silencieusement dégradé.
- Une écriture non atomique laissant un coffre à moitié écrit.

## Ce qui est hors périmètre, et pourquoi

Ces points sont **connus et documentés**, pas découverts. Les signaler comme
nouveaux vous coûtera du temps pour rien — mais un rapport qui **aggrave** l'un
d'eux, ou qui montre qu'il porte plus loin que ce qui est écrit, est très
bienvenu.

- **Du code hostile s'exécutant sous votre compte, coffre déverrouillé.** Il
  peut lire la mémoire de vos processus — ça reste vrai, le README l'énonce et
  rien n'y change. Deux conséquences concrètes qui en découlaient sont
  détaillées au §5.2 de [`docs/design.md`](docs/design.md) et partiellement
  refermées depuis : la racine d'installation vit désormais sous
  `%ProgramFiles%`, inscriptible aux seuls administrateurs, ce qui ferme le
  dépôt d'un faux client ; et lancer directement le vrai `sidvault-proxy.exe`
  pour obtenir la classe `Browser` exige maintenant que le processus parent
  soit un navigateur connu — une vérification qu'un test d'intrusion mené sur
  ce projet a motivée, et dont les limites assumées (parent déjà compromis,
  lanceur intermédiaire légitime) sont documentées dans
  `crates/sidvault-proxy/src/parent.rs`.
- **Le retour en arrière du fichier par un attaquant local déterminé.** Windows
  11 n'expose aucun compteur monotone infalsifiable aux droits d'un utilisateur
  standard. Le compteur de génération détecte les retours accidentels, pas un
  attaquant qui sait le remettre à jour.
- **Les connexions réseau de WebView2.** La fenêtre graphique s'appuie sur le
  moteur de rendu de Windows, dont le processus navigateur contacte Microsoft.
  Aucun code de ce projet n'ouvre de connexion ; les drapeaux de désactivation
  ont été essayés et n'y suffisent pas.
- **Le tampon interne du contrôle de saisie Win32.** Il appartient à `user32` et
  rien ne permet de l'effacer depuis l'extérieur du processus.
- **Un mot de passe maître faible.** Argon2id est calibré pour environ 1,5 s sur
  la machine, mais aucune fonction de dérivation ne sauve un mot de passe
  devinable.
- **Le vol du fichier-clé *et* du mot de passe maître.** Les deux ensemble
  ouvrent le coffre : c'est le fonctionnement voulu, pas une faille.

## État du projet

Ce logiciel n'a reçu **aucun audit de sécurité externe**. Le format de fichier
est figé et documenté ([`docs/format-svault.md`](docs/format-svault.md)), et
cette spécification a été validée en aveugle par une réimplémentation
indépendante — mais il n'existe pas de version stable, et le format peut encore
changer avant la 1.0.

Il n'y a pas de branche de maintenance : les correctifs vont sur `main`.
