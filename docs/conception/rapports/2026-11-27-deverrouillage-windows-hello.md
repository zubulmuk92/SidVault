# Rapport : déverrouillage par Windows Hello

Date : 2026-11-27. Branche : `deverrouillage-hello`, partie de `f3b9fca` (avant la fusion de `portefeuilles-validation` dans `main`).
Spec : `docs/conception/specs/2026-11-27-deverrouillage-windows-hello-design.md`. Plan : `docs/conception/plans/2026-11-27-deverrouillage-windows-hello.md`.

## Ce qui est livré

- **Noyau.** Keyslot `Hello` (code 4) : secret aléatoire de 32 octets, HKDF-SHA256 avec l'étiquette `sidvault-hello-v1`, `label_id` porté comme pour `Machine`, jamais compté comme porte de secours. `format-svault.md` (§3.2 et règle 8) et `reference-reader.py` (reconnaît le slot, ne l'ouvre pas) suivent.
- **Protocole.** `EnableHello` et `DisableHello`, sans champ, réservés à `Terminal` et `Renderer`, coffre déverrouillé requis ; `KeyslotKindWire::Hello`.
- **Agent.**
  - `win32/hello.rs` : clé RSA 2048 du fournisseur Passport (`MS_NGC_KEY_STORAGE_PROVIDER`), geste exigé à chaque usage, invite rattachée à la fenêtre ; chiffrement par BCrypt sur la clé publique, donc jamais d'invite au rescellement ; `HelloLogiciel`, faux Hello à clés RSA logicielles pour les tests.
  - `hello.rs` : fichier `hello.bin` (secret et échéance scellés, copie indicative de l'échéance, clé publique), service d'activation et de désactivation servi hors de l'acteur.
  - Acteur : messages internes pour activer, désactiver et déverrouiller par Hello. L'échéance scellée est jugée à l'horloge de l'agent. Chaque déverrouillage par mot de passe rescelle (nouveau secret, échéance repoussée de 7 jours).
- **Fenêtre native.** Bouton « Windows Hello », geste lancé automatiquement à l'ouverture, messages pour le délai écoulé et pour Hello indisponible. L'extension et l'application ouvrent déjà cette fenêtre : aucune modification de l'extension.
- **Application.** Bloc « Windows Hello » dans les Paramètres : état, bouton Activer / Désactiver, avertissement sur le PIN.
- **Conception.** `design.md` §4.2, §4.3 (correction du fournisseur, conséquences de l'option), §7.2 (`hello.bin`).

## Vérifications

| Commande | Résultat |
|---|---|
| `cargo test --all-features` | toutes les suites au vert, 0 échec |
| `cargo clippy --all-targets --all-features -- -D warnings` | aucun avertissement |
| `cargo fmt --all --check` | propre |
| `npm test` dans `extension/` | 289 tests, 0 échec |

Les parcours de `crates/sidvault-agent/src/hello.rs` (module `parcours`) font tourner le vrai acteur sur un vrai coffre avec le faux Hello : activation puis déverrouillage sans mot de passe, échéance en clair falsifiée sans effet, rescellement après mot de passe (l'ancien secret n'ouvre plus rien), désactivation (slot, fichier et clé retirés), désactivation sans fichier lisible, invite annulée, clé disparue, et échec d'écriture de `hello.bin` qui annule l'activation.

## Ce qui n'est pas vérifié automatiquement

La vraie invite Windows Hello ne peut pas être déclenchée par un test. Le code NCrypt (`HelloWindows`) compile et ses formats sont ceux du faux, mais il n'a pas tourné face à un vrai geste. Points à surveiller pendant l'essai : que l'invite apparaisse au premier plan (activation depuis l'application, l'agent étant un autre processus), et que les protections de processus de l'agent (`win32/mitigation.rs`) laissent bien charger le fournisseur Passport.

### Procédure de validation manuelle

Après avoir installé une version construite depuis cette branche (l'installation actuelle date du 30 août) :

1. Ouvrir l'application, déverrouiller par mot de passe, Paramètres, « Activer Windows Hello… ». L'invite Windows Hello doit apparaître ; poser le doigt. Attendu : « Windows Hello est activé. », état « Activé sur cette machine. ».
2. Verrouiller depuis l'application, puis « Déverrouiller… ». La fenêtre de l'agent s'ouvre et lance l'invite d'elle-même ; poser le doigt. Attendu : coffre ouvert sans saisie.
3. Verrouiller, puis déclencher le déverrouillage depuis l'extension dans Opera. Même résultat.
4. Verrouiller, ouvrir la fenêtre, fermer l'invite Hello. Attendu : la fenêtre reste ouverte et le mot de passe + fichier-clé ouvre le coffre.
5. Redémarrer la machine, déverrouiller par empreinte. Attendu : ça marche (c'est l'option choisie).
6. Paramètres, « Désactiver Windows Hello ». Attendu : la fenêtre ne propose plus le bouton.

En cas d'échec, le journal de l'agent porte le code d'erreur NCrypt (« Windows Hello : … a échoué (0x…) »).

## Écarts au plan

- Ordre de l'activation : le keyslot est inscrit avant l'écriture de `hello.bin` (la spec disait l'inverse), avec retrait du slot si l'écriture échoue. Même garantie, et c'est l'ordre du rescellement.
- Commande Tauri unique `basculer_hello(activer)` au lieu de deux.

## Suites possibles

- Le lecteur de référence Python ne connaît toujours pas le type `PasswordYubikey` (code 3) : écart antérieur à ce jalon.
- Délai de 7 jours réglable, si le besoin apparaît.
- Fusion : la branche part d'avant la fusion de `portefeuilles-validation` dans `main` ; un rebase ou une fusion sera nécessaire, sans recouvrement de fichiers attendu hors `docs/`.
