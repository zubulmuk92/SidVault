# SidVault — Spécification : export/impression des secrets TOTP

**Date :** 2026-08-21
**Statut : partiellement livré.** §4.3 (`qr::encoder_texte`) et §4.4
(`sidvault_core::totp::build_otpauth_uri`) sont implémentés et testés —
les deux briques pures et à risque cryptographique du plan. La pagination de
`sheet`, la fenêtre native et la commande `sidvault export-totp` elle-même
restent à écrire : c'est le gros du travail Win32/GDI, volontairement laissé
pour une passe dédiée plutôt que rendu à la hâte en fin de session.
**Portée :** `sidvault-cli` (nouvelle commande `export-totp`), extension mineure de `crates/sidvault-cli/src/recovery_kit/`
**Document liant :** `docs/design.md`. Aucune divergence attendue avec ce document — cette fonctionnalité n'y figurait pas, elle s'ajoute sans contredire aucun de ses points.

## 1. Le problème que cette fonctionnalité ferme

SidVault stocke déjà, pour chaque entrée qui le porte, un générateur TOTP complet (`TotpConfig` : secret, nombre de chiffres, période, algorithme — `crates/sidvault-core/src/model/entry.rs`) et génère lui-même les codes à la demande. Pour l'utilisateur qui a configuré son 2FA en pointant une application tierce (Google Authenticator ou autre) vers ce même secret, perdre l'accès à cette application — téléphone perdu, cassé, changé sans avoir exporté — le laisse sans second facteur, alors que SidVault connaît toujours le secret.

Le kit de récupération (`crates/sidvault-cli/src/recovery_kit/`) résout un problème voisin mais différent : il imprime, **une seule fois**, à la création du coffre, une clé qui n'est ensuite plus jamais réaffichable — parce que le coffre ne conserve que le keyslot qu'elle ouvre, jamais la clé elle-même. Les secrets TOTP sont dans une situation opposée : ils restent dans le coffre indéfiniment, et sont déjà révélables à la demande par le protocole existant (`RevealTotpConfig`). Cette fonctionnalité n'est donc pas un geste unique et irremplaçable comme le kit de récupération — c'est une **commande réexécutable à tout moment**, qui produit un support physique de secours pour reconfigurer une application d'authentification tierce.

## 2. Ce que ça fait

Une nouvelle commande, `sidvault export-totp`, en **mode direct** — comme `init`, `lister-sauvegardes`, `reinitialiser-mot-de-passe` — jamais par le pipe de l'agent.

1. Ouvre le coffre (mot de passe maître + fichier-clé ou Windows Hello, comme toute commande qui touche des secrets).
2. Énumère les entrées portant un `TotpConfig` configuré.
3. Si aucune : message clair (« aucune entrée TOTP dans ce coffre »), sortie sans rien afficher — pas une erreur.
4. Sinon : ouvre une fenêtre native (Win32/GDI, même famille que `recovery_kit::window`) qui affiche un feuillet — une ou plusieurs pages A4 — avec, pour chaque entrée, son titre et un code QR `otpauth://` scannable par n'importe quelle application d'authentification standard (Google Authenticator, Aegis, Bitwarden, etc.).
5. Un bouton Imprimer, comme le kit de récupération — même code de dessin pour l'écran et pour l'imprimante.

## 3. Ce que ça ne fait pas

- **Pas de sélection partielle.** Toutes les entrées TOTP du coffre sortent ensemble. Filtrer par dossier ou par entrée précise n'est pas exclu pour plus tard, mais n'est pas dans cette première version : YAGNI, et rien dans la demande initiale ne l'exigeait.
- **Pas de format texte alternatif** (secret Base32 en clair, à ressaisir à la main). Le QR `otpauth://` porte tout ce qu'il faut pour reconfigurer une application en un geste ; un second format alourdirait `sheet`/`draw` pour un besoin non exprimé.
- **Pas de confirmation supplémentaire au-delà du déverrouillage du coffre.** Cohérent avec le reste du produit : révéler un mot de passe n'exige pas de re-saisie du mot de passe maître, cette commande n'en exige pas non plus. Un texte d'avertissement à l'écran, juste avant l'impression, rappelle que le feuillet porte plusieurs secrets à la fois — voir §6.

## 4. Architecture

### 4.1 Réutilisation directe

- **`sheet`** (disposition pure, testable sans écran) — le concept de page A4 en unités abstraites, la marge, les styles typographiques, se réutilisent tels quels pour une nouvelle sorte de contenu (une liste d'entrées TOTP plutôt qu'une clé et un fichier-clé fixes).
- **`draw`** (dessin GDI, même code écran/imprimante) — inchangé dans son fonctionnement ; consommé par le nouveau contenu comme il l'est déjà par le kit de récupération.
- **`qr`** — presque réutilisable tel quel, avec une extraction ciblée (§4.3).

### 4.2 Nouveau

- **Disposition multi-page.** Le kit de récupération tient sur une seule page fixe ; un export TOTP porte un nombre variable d'entrées (zéro filtré en amont, potentiellement plusieurs dizaines). `sheet` gagne une fonction qui pagine une liste d'éléments de taille variable sur autant de pages A4 que nécessaire, chacune numérotée (« page 2/3 ») pour qu'une page égarée se remarque. Testée sans écran, comme le reste de `sheet` : vérifier qu'aucun élément ne déborde d'une page, à 1, à une dizaine et à plusieurs dizaines d'entrées.
- **`window` : une variante, pas une réécriture.** La fenêtre du kit de récupération est bâtie autour d'un contenu fixe connu au moment de la création du coffre. La variante TOTP reçoit une liste d'entrées de taille dynamique ; le squelette (boucle de messages, bouton Imprimer, aperçu à l'écran) est commun, seule la construction du contenu affiché diffère.

### 4.3 Extraction ciblée dans `qr` — **livré**

`encoder_fichier_cle(octets: &[u8])` encodait *un texte Base32 dérivé d'octets fixes*. Une URI `otpauth://` est déjà un texte complet, de longueur variable, pas des octets à encoder en Base32 au préalable. Le cœur générique déjà présent (`QrCode::encode_text(&texte, CORRECTION)`) est désormais exposé en `pub fn encoder_texte(texte: &str) -> Result<QrMatrix, CliError>` (`crates/sidvault-cli/src/recovery_kit/qr.rs`), et `encoder_fichier_cle` n'est plus qu'un habillage Base32 par-dessus. Aucun changement de comportement pour le kit de récupération existant — ses tests d'origine restent verts, inchangés — et deux tests neufs couvrent la nouvelle fonction : une URI `otpauth://` réaliste (pleine de minuscules et de symboles hors de l'alphabet alphanumérique QR, contrairement au Base32 majuscule du fichier-clé), et l'équivalence stricte entre les deux chemins pour la même charge.

### 4.4 Construction de l'URI `otpauth://` — **livré**

`pub fn build_otpauth_uri(label: &str, config: &TotpConfig) -> String` (`crates/sidvault-core/src/totp.rs`), l'inverse exact de `parse_otpauth_uri` déjà présent. Format standard (`otpauth://totp/<label>?secret=<base32>&algorithm=<SHA1|SHA256|SHA512>&digits=<6|8>&period=<n>`). `<label>` est encodé en pourcentage (RFC 3986, segment de chemin) — un titre d'entrée peut porter n'importe quel caractère, y compris `/`, `?`, `&` ou hors ASCII, qu'une URI ne peut pas porter tel quel ; `<base32>` est `TotpConfig.secret` réencodé en Base32. Aucun champ `issuer` séparé : le label suffit à distinguer les entrées sur le feuillet imprimé. Quatre tests : aller-retour par `parse_otpauth_uri` pour les trois algorithmes et une période non standard, encodage effectif des caractères spéciaux du label (vérifié qu'aucun n'atteint le segment de chemin tel quel), et conservation exacte d'un secret de longueur arbitraire.

## 5. Où vit le code, et pourquoi

Même raisonnement que `recovery_kit` (`docs/design.md` §7.1, rappelé dans `crates/sidvault-cli/src/recovery_kit/mod.rs`) : la classe `Terminal` (le CLI) est de toutes les classes de confiance la seule autorisée à manipuler ce genre de secret hors du pipe, et `sidvault-ui` reste interdite puisqu'elle linke un moteur de rendu web. `export-totp` s'ajoute donc à `sidvault-cli`, en mode direct, sans passer par l'agent — qui ne sait de toute façon pas construire de fenêtre de ce genre, et n'a aucune raison d'apprendre à le faire pour cette seule commande.

## 6. Ce qui reste à l'écran, en toutes lettres

Avant que le contenu ne s'affiche, un texte visible sur la fenêtre — pas une boîte de dialogue à part, pas de re-saisie — rappelle : « ce feuillet porte N secrets d'authentification à deux facteurs ; qui le lit ou le photographie peut se faire passer pour vous sur ces N services ». Ce n'est pas un contrôle d'accès (le coffre déverrouillé reste la seule barrière), c'est de l'honnêteté sur ce que l'utilisateur s'apprête à imprimer — le même principe que `crate::journal::warn_development_manifest` applique déjà ailleurs dans le projet : ne jamais laisser une limite ou un risque implicite.

## 7. Tests

- `sheet` : pagination pure — 0, 1, quelques, plusieurs dizaines d'entrées ; aucun débordement de page à aucune de ces tailles.
- `qr::encoder_texte` : aller-retour d'un texte arbitraire (pas seulement du Base32 fixe comme aujourd'hui), y compris une URI `otpauth://` réaliste ; les tests existants de `encoder_fichier_cle` restent verts sans modification.
- Construction de l'URI `otpauth://` : aller-retour — un label avec des caractères à encoder en pourcentage, les trois algorithmes, 6 et 8 chiffres, une période non standard — vérifiée par relecture de l'URI produite, pas seulement par inspection visuelle.
- `export-totp` sur un coffre sans aucune entrée TOTP : message clair, aucune fenêtre.
- `export-totp` sur un coffre avec des entrées TOTP et d'autres sans : seules les premières apparaissent sur le feuillet.

## 8. Critère de fin

Un coffre de test avec plusieurs entrées TOTP (différents algorithmes, différentes longueurs de code) exporté par `sidvault export-totp`, le feuillet imprimé (ou son aperçu écran) scanné avec une vraie application d'authentification, et les codes qu'elle produit vérifiés identiques à ceux que `sidvault-agent` calcule pour les mêmes entrées au même instant.
