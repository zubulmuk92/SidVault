# Mode agent du CLI `sidvault` — rapport

**Portée :** `crates/sidvault-cli/**`, `Cargo.toml` racine, `Cargo.lock`.
Aucun fichier de `crates/sidvault-core/`, `crates/sidvault-agent/`,
`crates/sidvault-testclient/` ni `docs/` n'a été modifié.

---

## 1. Ce qui change, en une phrase

Quand un `sidvault-agent` tourne et détient déjà la clé de coffre, `sidvault`
lui parle par le pipe nommé au lieu d'ouvrir le fichier lui-même : le mot de
passe maître est tapé **une fois par déverrouillage**, plus une fois par
commande. C'est le seul bénéfice visé, et la transcription du §5 le montre de
bout en bout.

## 2. Fichiers

| Fichier | Rôle |
|---|---|
| `src/agent/mod.rs` (nouveau) | Choix du transport et **annonce** du mode retenu |
| `src/agent/sid.rs` (nouveau) | SID de l'utilisateur courant, nom du pipe |
| `src/agent/client.rs` (nouveau) | Transport : connexion, trames, poignée de main |
| `src/agent/session.rs` (nouveau) | Les gestes du CLI en messages du protocole |
| `src/bin/sidvault.rs` | Aiguillage des sept commandes, affichage et saisie partagés |
| `src/errors.rs` | Six variantes de mode agent, traduction depuis `ErrorKind`, codes de sortie |
| `src/selector.rs` | Résolution du sélecteur extraite en `resolve_position` |
| `src/lib.rs`, `Cargo.toml`, `Cargo.lock` | Module `agent`, dépendance `sidvault-proto`, trois fonctionnalités `windows-sys` |

## 3. Les décisions déjà prises, et où elles sont implémentées

1. **Sélection du transport** — `agent::choisir` construit le nom du pipe à
   partir du SID résolu à l'exécution, avec exactement la même forme que
   `crates/sidvault-agent/src/pipe.rs`, ouvre le pipe, fait `Hello`, et retombe
   en mode direct sinon. `--instance-tag` suit la convention de l'agent.
   Le test `le_nom_du_pipe_incorpore_le_sid_et_l_etiquette` de `src/agent/sid.rs`
   est le jumeau de celui de l'agent, avec les mêmes valeurs attendues : une
   divergence de forme se verrait dans l'un des deux.

2. **Commandes routées** — `list`, `show`, `totp`, `generate`, `add`, `edit`,
   `remove`. `init` et `import` restent en mode direct, et l'en-tête de
   `src/bin/sidvault.rs` ainsi que les commentaires de `run_init` / `run_import`
   disent pourquoi : l'agent n'a pas de `CreateVault`, et un import est une
   écriture en lot que le protocole découperait en une requête et une réécriture
   complète du fichier par entrée.

3. **Déverrouillage** — `AgentSession::ensure_unlocked` interroge `Status` ; en
   `verrouillé` ou `verrouillé-session`, il lit le mot de passe maître dans
   l'invite masquée, lit le fichier-clé sur le disque, et envoie un unique
   `Unlock`. Aucun chemin de fichier ne transite. Le tampon de saisie est
   libéré explicitement dès la trame construite.

4. **Jamais de dégradation silencieuse** — `agent::choisir` renvoie toujours une
   annonce, imprimée sur la **sortie d'erreur** avant toute invite (pour ne pas
   polluer les données de `sidvault list`), et le mode agent est annoncé comme le
   mode direct. Six raisons de repli sont distinguées et formulées séparément :
   aucun agent, refus de l'agent, version de protocole, échec de transport, nom
   de pipe non résolu, coffre hors agent. Un test parcourt les six et vérifie
   que chaque phrase nomme le mode **et** donne une raison.

5. **Aucun démarrage automatique de l'agent** — le repli « aucun agent » se
   contente de mentionner une fois que lancer `sidvault-agent` évite de retaper
   le mot de passe. Rien n'est lancé.

6. **Réemploi** — la correspondance du sélecteur vit désormais dans
   `selector::resolve_position`, appelée par les deux modes ; `selector::resolve`
   n'en est plus qu'une enveloppe pour les métadonnées du noyau. Les deux modes
   produisent les **mêmes** types de rendu (`commands::list::EntrySummary`,
   `commands::show::ShownEntry`) et passent par les mêmes `afficher_liste`,
   `afficher_entree`, `sortir_valeur_generee`. Les invites de `add` et `edit`
   sont partagées (`saisir_ajout`, `saisir_edition`), la génération de mot de
   passe étant injectée par l'appelant — l'agent en mode agent, `sidvault-core`
   en mode direct. Le presse-papiers est inchangé.

## 4. Ce qui a été ajouté pour rendre la vérification possible

`sidvault` refuse son mot de passe maître ailleurs que dans une invite masquée
d'un vrai terminal, et cette propriété n'a pas été touchée. `sidvault-devtest`
ne peut pas produire la transcription du mode agent : l'agent ne lui attribue
aucune classe de confiance, son manifeste de développement ne connaissant que
quatre noms de binaires (`docs/j2a-spec.md` §4.2.1).

L'affordance retenue est donc une option **compilée hors du binaire livré** :
`--mot-de-passe-de-test`, derrière `#[cfg(feature = "devtest")]` — le champ,
l'option `clap` et la branche qui la lit n'existent pas sans cette
fonctionnalité, qui n'est pas activée par défaut. Le §5 point 13 le montre :
le binaire construit sans elle rejette l'option comme inconnue, et le §5 point 1
montre qu'il refuse toujours un mot de passe maître sur une entrée standard non
interactive.

## 5. Transcription de vérification

Agent isolé (`--instance-tag verif`) contre un coffre isolé créé par
`sidvault-devtest`, `LOCALAPPDATA` pointant sur la racine de test dans les deux
processus.

```
$ sidvault-devtest --coffre <tmp>\SidVault\vault.svault --mot-de-passe "MotDePasseMaitre-Test-2026" init --confirmer
Argon2id calibré : 128 Mio, 1 passe(s), parallélisme 4.
Clé de récupération (test) : TOCCL3C-HU5UTMV-VFKY37L-EVFPULM-OPELYF2-MQONE6O-IANUJ34-XRW7TS7
Coffre créé : <tmp>\SidVault\vault.svault
$ sidvault-devtest ... add --title GitHub --username zubulmuk92 --password s3cr3t-de-test
Entrée ajoutée : bb860956fa3ff3eda96552f6a10541f5
$ sidvault-devtest ... add --title Banque --username chris --password mdp-banque --totp-secret GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
Entrée ajoutée : 08813a4eeb8c6005a147baafde4587e9
```

### 1) Aucun agent, binaire construit avec `devtest` mais sans l'option : le refus tient

```
$ sidvault --instance-tag verif list
Mode direct : ce processus ouvre le coffre lui-même et demande le mot de passe maître. Aucun agent SidVault n'écoute sur \\.\pipe\sidvault-S-1-5-21-…-1001-verif ; lancer « sidvault-agent » évite de retaper ce mot de passe à chaque commande.
Erreur : l'entrée standard n'est pas un terminal : le mot de passe maître ne peut être saisi que dans un vrai terminal, jamais par un argument, une variable d'environnement, un fichier ou un tube. Lancez cette commande depuis un terminal interactif.
code de sortie : 2
```

### 2) Aucun agent : repli en mode direct, annoncé

```
$ sidvault --instance-tag verif --mot-de-passe-de-test "…" list
Mode direct : ce processus ouvre le coffre lui-même et demande le mot de passe maître. Aucun agent SidVault n'écoute sur \\.\pipe\sidvault-S-1-5-21-…-1001-verif ; lancer « sidvault-agent » évite de retaper ce mot de passe à chaque commande.
bb860956  GitHub                          zubulmuk92                -
08813a4e  Banque                          chris                     -
code de sortie : 0
```

### Démarrage de l'agent

```
$ LOCALAPPDATA=<tmp> sidvault-agent --instance-tag verif
[sidvault-agent] AVERTISSEMENT : mode développement : le manifeste d'empreintes est reconstruit à chaque démarrage par balayage de \\?\…\target\debug, 2 binaire(s) accepté(s) — AUCUNE garantie contre un attaquant capable d'écrire à côté de l'agent (docs/j2a-spec.md §4.2.1)
[sidvault-agent] coffre présent à <tmp>\SidVault\vault.svault
[sidvault-agent] écoute sur \\.\pipe\sidvault-S-1-5-21-…-1001-verif
```

### 3) `list` en mode agent : le mot de passe est demandé une fois

```
$ sidvault --instance-tag verif --mot-de-passe-de-test "…" list
Mode agent : commande servie par sidvault-agent 0.1.0 sur \\.\pipe\sidvault-S-1-5-21-…-1001-verif.
Coffre déverrouillé dans l'agent : les commandes suivantes ne redemanderont pas ce mot de passe tant qu'il le restera.
bb860956  GitHub                          zubulmuk92                -
08813a4e  Banque                          chris                     -
code de sortie : 0
```

### 4) La commande suivante ne demande rien — aucun secret sur sa ligne de commande

```
$ sidvault --instance-tag verif list
Mode agent : commande servie par sidvault-agent 0.1.0 sur \\.\pipe\sidvault-S-1-5-21-…-1001-verif.
Coffre déjà déverrouillé par l'agent : aucun mot de passe demandé.
bb860956  GitHub                          zubulmuk92                -
08813a4e  Banque                          chris                     -
code de sortie : 0
```

### 5) `show` rend le bon secret, par l'agent, sans mot de passe

```
$ sidvault --instance-tag verif show github --afficher
Mode agent : commande servie par sidvault-agent 0.1.0 sur \\.\pipe\sidvault-S-1-5-21-…-1001-verif.
Coffre déjà déverrouillé par l'agent : aucun mot de passe demandé.
Titre       : GitHub
Utilisateur : zubulmuk92
Avertissement : le mot de passe est affiché en clair ci-dessous.
Mot de passe : s3cr3t-de-test
code de sortie : 0
```

### 6) `totp` et `generate`, toujours sans mot de passe

```
$ sidvault --instance-tag verif totp banque
Mode agent : … Coffre déjà déverrouillé par l'agent : aucun mot de passe demandé.
117049 (expire dans 20s)

$ sidvault --instance-tag verif generate --longueur 24
Mode agent : commande servie par sidvault-agent 0.1.0 sur \\.\pipe\sidvault-S-1-5-21-…-1001-verif.
.]BB/m6.)ry2%1e0QE7Mr~OJ
```

`generate` n'a provoqué **aucun** déverrouillage : la génération est servie
coffre verrouillé, et exiger le mot de passe maître pour elle aurait été une
invite gratuite.

### 7) `add --generer`, `edit` et `remove` par l'agent

```
$ printf 'Forge interne\nchris\nhttps://forge.exemple\nnote de test\n\n' | sidvault --instance-tag verif add --generer
Mode agent : … Coffre déjà déverrouillé par l'agent : aucun mot de passe demandé.
Titre : Nom d'utilisateur (facultatif) : URL (facultative) : Mot de passe généré : 1|T:xVy5X|=6vruCX[A]
Note (facultative) : Secret TOTP, … : Entrée ajoutée : fa043f553ffed8c2b7a7bb5a68a50c19

$ sidvault --instance-tag verif show forge --afficher
Titre       : Forge interne
Utilisateur : chris
URL         : https://forge.exemple
Note        : note de test
Mot de passe : 1|T:xVy5X|=6vruCX[A]

$ printf '\n\n\nn\nnote modifiee par l agent\n\n' | sidvault --instance-tag verif edit forge
… Entrée modifiée : fa043f553ffed8c2b7a7bb5a68a50c19
$ sidvault --instance-tag verif show forge --afficher
Note        : note modifiee par l agent
Mot de passe : 1|T:xVy5X|=6vruCX[A]      (inchangé, comme demandé)

$ sidvault --instance-tag verif remove forge --oui
Entrée supprimée : Forge interne
```

### 8) Conservation d'un générateur TOTP à l'édition : dite, pas subie

```
$ printf '\n\n\nn\n\n\n' | sidvault --instance-tag verif edit banque
… Secret TOTP, Base32 ou URI otpauth:// [existant, laissez vide pour le conserver] :
Avertissement : le générateur TOTP a été conservé avec les paramètres standard (6 chiffres, 30 s, SHA-1). Le protocole de l'agent n'en transporte que la graine, jamais ses paramètres d'origine : si ce générateur en utilisait d'autres, ressaisissez son URI otpauth:// pour les rétablir.
Entrée modifiée : 08813a4eeb8c6005a147baafde4587e9
```

### 9) Ce que l'agent a écrit est bien sur le disque

Relecture du fichier en mode direct, dans un processus séparé :

```
$ sidvault-devtest --coffre <tmp>\SidVault\vault.svault --mot-de-passe "…" list
bb860956  GitHub  zubulmuk92  -
08813a4e  Banque  chris  -
$ sidvault-devtest --coffre <tmp>\SidVault\vault.svault --mot-de-passe "…" totp banque
633342 (expire dans 20s)
```

Le code TOTP est le même que celui rendu par l'agent à la même seconde : la
graine a survécu à l'aller-retour par le protocole.

### 10) `--coffre` désignant un autre coffre que celui de l'agent

```
$ sidvault --instance-tag verif --coffre <tmp>\autre\autre.svault --mot-de-passe-de-test "…" list
Mode direct : ce processus ouvre le coffre lui-même et demande le mot de passe maître. La commande porte sur <tmp>\autre\autre.svault, alors que l'agent ne sert que <tmp>\SidVault\vault.svault — aucun message du protocole ne permet de lui désigner un autre fichier.
2a7a929f  Ailleurs                        -                         -
code de sortie : 0
```

### 11) Un agent joignable qui nous refuse

`sidvault` recompilé sans la fonctionnalité `devtest` pendant que l'agent
tourne : son empreinte change, le manifeste en mémoire ne la connaît plus.

```
$ sidvault --instance-tag verif --mot-de-passe-de-test "…" list
error: unexpected argument '--mot-de-passe-de-test' found      (binaire livré : l'option n'existe pas)

$ sidvault --instance-tag verif list
Mode direct : ce processus ouvre le coffre lui-même et demande le mot de passe maître. Un agent SidVault écoute sur \\.\pipe\sidvault-S-1-5-21-…-1001-verif mais a refusé cette connexion (l'agent a fermé la connexion sans répondre) : il ne détient donc pas le coffre pour cette commande. Si « sidvault » vient d'être recompilé ou mis à jour, redémarrez l'agent pour qu'il en reprenne l'empreinte.
Erreur : l'entrée standard n'est pas un terminal : …
code de sortie : 2
```

Côté agent, au même instant :

```
[sidvault-agent] AVERTISSEMENT : connexion rejetée : empreinte inconnue du manifeste : le client a peut-être été mis à jour, redémarrez l'agent
```

Le conseil donné par le message était le bon : agent redémarré, le mode agent
reprend immédiatement.

### 12) Verrouillage en cours de session : une invite, une seule

`lock` envoyé par `sidvault-testclient`, puis deux `list` :

```
$ sidvault-testclient \\.\pipe\sidvault-…-verif   (script : lock, status)
OK
EVENT verrouillé
STATUS state=verrouillé vault_present=true manifest_mode=Development protocol_version=1

$ sidvault --instance-tag verif --mot-de-passe-de-test "…" list
Mode agent : …
Coffre déverrouillé dans l'agent : les commandes suivantes ne redemanderont pas ce mot de passe tant qu'il le restera.
…
$ sidvault --instance-tag verif list
Mode agent : …
Coffre déjà déverrouillé par l'agent : aucun mot de passe demandé.
…
```

### Suite de tests

```
cargo fmt --all --check                                              → propre
cargo clippy --workspace --all-targets --all-features -- -D warnings → propre
cargo test --workspace                                               → 391 passés, 0 échoué, 1 ignoré
```

Les 391 sont les 375 d'avant plus 16 nouveaux (5 sur les annonces et le
filtrage de coffre, 6 sur la construction des brouillons d'entrée, 2 sur le nom
du pipe et le SID, 3 sur `resolve_position`). Le test ignoré,
`regenerer_le_corpus` de `sidvault-core`, l'était déjà.

---

## 6. Écarts et points à connaître

1. **Le coffre servi par l'agent n'est pas vérifiable.** Aucun message du
   protocole ne porte de chemin de fichier — c'est une propriété voulue — donc
   rien ne permet de confirmer que l'agent sert bien le fichier que cette
   invocation vise. Le mode agent est donc réservé au cas où le coffre résolu est
   **exactement** celui que l'agent résoudrait par la même règle
   (`%LOCALAPPDATA%\SidVault\vault.svault`) ; tout `--coffre` ailleurs bascule en
   mode direct avec le message du §5 point 10. L'hypothèse résiduelle est que
   l'agent et le CLI voient le même `%LOCALAPPDATA%`, ce qui est vrai pour deux
   processus de la même session ouverte — et faux si l'agent a été lancé avec un
   environnement modifié, comme dans la transcription ci-dessus, où les deux ont
   été alignés à la main.

2. **Les paramètres d'un générateur TOTP ne survivent pas à une édition en mode
   agent.** `RevealSecret` avec `TotpSeed` ne rend que la graine, et
   `EntrySummary` n'expose qu'un booléen `has_totp` : conserver un générateur
   existant le fait repartir avec 6 chiffres, 30 s et SHA-1. Une entrée issue
   d'une URI `otpauth://` à huit chiffres ou à pas de soixante secondes serait
   donc réellement modifiée. Le mode direct, lui, le restaure intégralement. Le
   CLI l'annonce à chaque fois (§5 point 8) plutôt que de le laisser passer.
   La correction propre relève du protocole, pas du CLI : il faudrait que
   `EntrySummary` porte les paramètres du générateur, ou qu'un `UpdateEntry`
   puisse dire « ne touche pas au TOTP ». Les deux sont des modifications de
   `sidvault-proto` et de l'agent, hors du périmètre confié.

3. **Le presse-papiers reste écrit par le CLI dans les deux modes.**
   `docs/j2a-spec.md` §6.3 prévoit que ce soit l'agent qui l'écrive, mais
   `CopyToClipboard` est délibérément différé par l'ossature de l'agent. Le
   chemin existant est donc conservé tel quel, sans duplication.

4. **`sidvault-cli` lie maintenant `sidvault-core` *et* `sidvault-proto`.** C'est
   la conséquence directe de garder les deux modes dans un seul binaire, et la
   classe `Terminal` l'autorise (`docs/design.md` §5.2 point 3). Deux endroits du
   mode agent utilisent `sidvault-core` sans faire de cryptographie de coffre :
   l'analyse d'un secret TOTP saisi (`entry_input::parse_totp_field`, pour
   refuser une saisie invalide dans les termes du CLI plutôt que de recevoir un
   `InvalidGeneratorParams` de l'agent) et le séparateur par défaut des phrases
   de passe, recopié pour que les deux modes rendent la même chose.

5. **Duplication assumée : SID et nom du pipe.** `src/agent/sid.rs` réécrit ce
   que `crates/sidvault-agent/src/win32/security.rs` et `pipe.rs` font déjà,
   plutôt que de faire dépendre le CLI du crate de l'agent — ce serait faire
   dépendre un client de son serveur, et lier `tokio` au CLI. Un test jumeau
   épingle la forme du nom des deux côtés. La suppression propre de cette
   duplication demanderait un crate neutre, hors périmètre.

6. **Aucun délai de garde sur les lectures du pipe.** Une lecture attend l'agent
   indéfiniment. C'est délibéré : `Unlock` déclenche une dérivation Argon2id
   d'environ une seconde et demie, qu'un délai mal choisi transformerait en échec
   intermittent. Documenté dans `src/agent/client.rs`.

7. **Codes de sortie.** `3` (agent injoignable) et `4` (coffre verrouillé)
   reprennent les valeurs de `docs/j2a-spec.md` §6.4 ; les codes déjà attribués
   n'ont pas été renumérotés pour s'en rapprocher, ce qui aurait cassé sans
   avertissement un script existant.

8. **Documentation à mettre à jour, si vous le jugez utile** — je n'ai touché à
   aucun fichier hors de mon périmètre :
   - `README.md` affirme « Chaque commande vous demande votre mot de passe
     maître : l'agent résident qui gardera la clé en mémoire n'est pas encore
     livré » et liste « L'agent résident » parmi ce qui n'est pas livré. L'agent
     et son mode CLI existent maintenant, même en ossature réduite.
   - `docs/j2a-spec.md` §6.2 décrit un arbre de commandes (`status`, `unlock`,
     `lock`, `keyslot list`, `--json`, `--field`) que ce CLI n'expose pas : la
     consigne était de conserver l'analyse d'arguments existante, donc l'écart
     entre le CLI réel et cette section reste entier — il n'a pas été creusé par
     ce changement, mais il n'est pas comblé non plus.
