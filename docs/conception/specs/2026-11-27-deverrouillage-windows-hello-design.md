# Déverrouillage par Windows Hello (empreinte ou PIN), sans mot de passe maître

Date : 2026-11-27. Statut : à valider.

## 1. Intention

L'utilisateur veut ouvrir son coffre d'un geste Windows Hello (empreinte digitale, ou PIN Windows en secours, Windows ne permet pas d'exiger le doigt seul) au lieu de taper le mot de passe maître et de désigner le fichier-clé. Le geste doit marcher depuis l'application et depuis l'extension, après un redémarrage compris. Le mot de passe maître + fichier-clé reste en permanence un moyen de secours.

## 2. Ce qui existe aujourd'hui

- `Unlock` n'accepte que mot de passe + fichier-clé (`UnlockArgs`). Aucun appel NCrypt ni TPM n'existe : Windows Hello n'est implémenté nulle part, même comme second facteur.
- L'application et l'extension ne déverrouillent jamais elles-mêmes : elles envoient `RequestUnlockWindow`, et l'agent affiche **sa** fenêtre Win32 (`crate::win32::unlock_window`, orchestrée par `crate::unlock_prompt`). C'est cette fenêtre qui portera le geste Hello : aucune modification de l'extension n'est nécessaire, et aucun secret ne passe par WebView2 ni par le navigateur.
- Le noyau sait ajouter et retirer des keyslots (`UnlockedVault::add_keyslot` / `remove_keyslot`), et le format a déjà accueilli un nouveau type (`PasswordYubikey`, code 3) sans changer de version.

## 3. Arbitrage de sécurité retenu (option B, choisie par l'utilisateur)

Option écartée (A) : un bloc chiffré par Hello en mémoire de l'agent seulement, mot de passe exigé à chaque redémarrage. Écartée par l'utilisateur au profit du confort après redémarrage.

Option retenue (B) : **un keyslot dédié, persistant, ouvrable par le seul geste Hello.**

Conséquences assumées, à reporter dans `docs/design.md` :

- **Vol de la machine.** Le voleur doit produire un geste Hello : l'empreinte, ou le **PIN Windows**. Le PIN est protégé par l'anti-martèlement du TPM, mais un PIN vu par-dessus l'épaule suffit. Cela contredit la phrase de `design.md` §4.3 « le mot de passe maître reste exigé même sur machine enrôlée » : elle devient vraie seulement quand l'option est désactivée.
- **Délai.** Le mot de passe redevient obligatoire 7 jours après le dernier déverrouillage par mot de passe. La date d'expiration est scellée avec le secret (§5.2), donc impossible à prolonger sans avoir déjà ouvert le coffre.
- **Retrait d'une empreinte.** Sans effet tant qu'un autre geste Hello existe (autre doigt, PIN).
- **Réinitialisation de Windows Hello** (PIN supprimé ou réinitialisé, profil Windows recréé). La clé Hello disparaît avec le conteneur ; le bouton Hello échoue avec un message clair, le mot de passe marche toujours. L'utilisateur désactive puis réactive l'option. Aucune donnée perdue.
- **Changement de machine, copie du coffre.** La clé Hello ne quitte jamais le TPM local : le keyslot Hello d'un coffre copié ailleurs n'ouvre rien. On réactive l'option sur la nouvelle machine.
- **Sauvegardes.** Les copies de `backups\` antérieures à une désactivation gardent le keyslot Hello. Qui détient une telle copie **et** le fichier scellé **et** un geste Hello sur cette machine l'ouvre. Risque accepté : ces trois conditions donnent déjà accès au coffre courant.
- **Malware local.** Un programme du même compte peut demander un déchiffrement Hello ; Windows affiche alors son invite, que l'utilisateur doit valider. Hors périmètre v1 (§2 du design), comme aujourd'hui.

## 4. Ce qui est construit

### 4.1 Noyau : keyslot `Hello`

- `KeyslotKind::Hello`, code **4** dans le format. Facteur : un secret aléatoire de 32 octets, dérivé par HKDF-SHA256 comme la clé de récupération (pas d'Argon2 : le secret a déjà 256 bits d'entropie). Champs Argon2 nuls comme pour `Recovery`.
- `label_id` est autorisé (non nul) pour `Hello`, comme pour `Machine` : il relie le keyslot au fichier scellé et à la clé Hello de cette machine. Il n'est pas couvert par l'AAD (`format-svault.md` §12.2) ; un `label_id` falsifié ne fait qu'empêcher la désactivation propre, jamais ouvrir quoi que ce soit, car le déverrouillage essaie tous les slots `Hello`.
- `Credentials::Hello { secret: &[u8] }`.
- `add_keyslot` l'accepte en plusieurs exemplaires (un par machine). `remove_keyslot` le traite comme `Machine` : il ne compte pas comme porte de secours, le garde-fou `WouldStrandVault` est inchangé.
- Mise à jour de `docs/format-svault.md` (table des `kind`, règles de validation) et de `docs/reference-reader.py` (accepter le code 4, champs Argon2 nuls, ouverture HKDF).

### 4.2 Agent : fichier scellé `hello.bin`

Dans `%LOCALAPPDATA%\SidVault\`, à côté du coffre. Contenu :

| Champ | Taille | Rôle |
|---|---|---|
| magie `SVHELLO1` | 8 | reconnaissance |
| `label_id` | 8 | keyslot et clé Hello correspondants |
| `expire_ms` en clair | 8 | **indicatif** : décide seulement si la fenêtre propose le bouton |
| clé publique RSA (`BCRYPT_RSAPUBLIC_BLOB`) | variable, préfixée de sa longueur | rescellement sans invite (§4.4) |
| texte chiffré RSA | variable, préfixé de sa longueur | `secret (32) ‖ expire_ms (8)` chiffrés par la clé publique |

L'expiration qui fait foi est celle du texte chiffré. Celle en clair peut être falsifiée par qui écrit le fichier, sans autre effet que d'afficher ou masquer le bouton.

### 4.3 Agent : module `hello` (Windows Hello via NCrypt)

- Fournisseur `MS_NGC_KEY_STORAGE_PROVIDER` (« Microsoft Passport Key Storage Provider ») : clé RSA 2048 dans le conteneur Windows Hello de l'utilisateur, adossée au TPM, dont chaque déchiffrement demande le geste Hello (`NCRYPT_NGC_CACHE_TYPE_PROPERTY` à « authentification obligatoire »). Nom de clé `<SID>//SidVault//<label_id en hexadécimal>`. C'est le mécanisme de KeePassWinHello.
- Correction de `design.md` §4.3 : le fournisseur `MS_PLATFORM_CRYPTO_PROVIDER` avec `NCRYPT_UI_POLICY_PROPERTY` qui y est décrit ne déclenche pas Windows Hello (il demande un mot de passe de clé). Le paragraphe est corrigé.
- Opérations : créer la clé (invite Hello, avec la fenêtre propriétaire au premier plan) et exporter sa clé publique ; déchiffrer (invite Hello, parentée à la fenêtre de déverrouillage) ; supprimer la clé. Le chiffrement se fait par BCrypt sur la clé publique conservée, jamais par la clé Hello, pour qu'il ne puisse déclencher aucune invite.
- Remplissage PKCS#1 v1.5 (celui que le fournisseur Passport accepte). Aucun oracle de remplissage exposé : chaque déchiffrement exige un geste humain.
- Derrière un trait (`CoffreHello`) pour que toute la logique se teste avec un faux Hello, sans bureau interactif.

### 4.4 Agent : comportements

- **Activer** (`EnableHello`, sans champ, coffre déverrouillé, classes `Terminal` et `Renderer`, refusé à `Browser`). Hors de l'acteur, sur la tâche de la connexion, car l'invite bloque : créer la clé Hello (invite) ; tirer `label_id` et le secret ; écrire `hello.bin` ; puis, dans l'acteur, ajouter le keyslot et réécrire le coffre. Si l'ajout échoue, `hello.bin` et la clé sont supprimés. Si un keyslot Hello de cette machine existe déjà, il est remplacé.
- **Désactiver** (`DisableHello`, mêmes règles). Retirer du coffre les keyslots `Hello` portant le `label_id` de `hello.bin` (tous les keyslots `Hello` si `hello.bin` est absent ou illisible), réécrire le coffre, supprimer `hello.bin` et la clé Hello. Aucune invite.
- **Déverrouiller par Hello** (interne à l'agent, jamais un message du protocole : le secret ne sort pas du processus). Déchiffrer `hello.bin` (invite), vérifier l'expiration scellée contre l'horloge de l'agent, puis ouvrir le coffre avec `Credentials::Hello`. Un succès réarme la temporisation comme un mot de passe correct ; un échec Hello (annulé, geste refusé) n'est pas compté comme mauvais mot de passe, Windows applique déjà son propre anti-martèlement.
- **Rescellement après un déverrouillage par mot de passe**, si `hello.bin` existe : nouveau secret, nouvelle expiration (maintenant + 7 jours), chiffrés par la clé publique, keyslot `Hello` du même `label_id` remplacé, coffre réécrit puis `hello.bin` réécrit. Aucune invite. Un échec ne fait que journaliser : Hello sera simplement indisponible jusqu'au prochain mot de passe.
- `ListKeyslots` expose le nouveau type (`KeyslotKindWire::Hello`) : c'est ce que l'application lit pour afficher l'état de l'option.

### 4.5 Fenêtre de déverrouillage native

- Si `hello.bin` existe et que son expiration indicative n'est pas passée : un bouton « Windows Hello » au-dessus du champ mot de passe, et le geste est **lancé automatiquement** à l'ouverture de la fenêtre. Annuler l'invite laisse la fenêtre ouverte sur le mot de passe.
- Si l'expiration est passée : pas de bouton, une ligne « Mot de passe requis : 7 jours depuis le dernier » au-dessus du champ.
- Échec de déchiffrement (clé Hello disparue) : message « Windows Hello n'est plus disponible pour SidVault. Saisis ton mot de passe, puis réactive l'option dans les paramètres. »
- L'extension et l'application n'ont rien à changer pour en profiter : elles affichent déjà cette fenêtre.

### 4.6 Application : panneau Paramètres

Un bloc « Windows Hello » : état (activé ou non, lu par `ListKeyslots`), bouton « Activer » ou « Désactiver ». L'activation affiche l'invite Windows Hello ; le résultat est rendu dans `#messages`. La liste « Machines enrôlées » n'affiche pas les keyslots Hello.

## 5. Non-objectifs

- Le keyslot `Machine` (mot de passe + Hello à la place du fichier-clé) reste non implémenté.
- Pas de commande CLI pour activer Hello (la CLI garde le mot de passe).
- Pas de réglage du délai de 7 jours dans cette itération : une constante, réglable plus tard si le besoin apparaît.
- Pas d'exigence « empreinte seule, sans PIN » : Windows ne l'offre pas.

## 6. Tests

- Noyau : création et ouverture d'un keyslot `Hello`, rejet d'un faux secret, coexistence avec les autres slots, validation du format (Argon2 nul, `label_id` permis), `remove_keyslot` ne le compte pas comme secours ; lecteur de référence Python sur un coffre portant un slot `Hello`.
- Agent, avec un faux Hello : activer puis déverrouiller ; expiration scellée dépassée refusée même si l'expiration en clair est falsifiée ; rescellement après mot de passe ; désactiver retire le slot et le fichier ; `Browser` refusé pour `EnableHello`/`DisableHello` ; clé Hello disparue rend un échec propre.
- Proto : nouveaux messages et table d'autorisation.
- **Non automatisable** : la vraie invite Windows Hello. Validation manuelle par l'utilisateur sur sa machine (activer dans l'application, verrouiller, déverrouiller par empreinte depuis l'application puis depuis l'extension, puis par mot de passe), décrite dans le rapport.

## 7. Laissé au constructeur

Disposition exacte des contrôles dans la fenêtre native, textes secondaires, découpage en modules dans l'agent.
