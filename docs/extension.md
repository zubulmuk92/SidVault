# L'extension navigateur

**Date :** 2026-08-17
**État :** fonctionnelle contre un faux agent local, et le relais
`sidvault-proxy` existe désormais (`crates/sidvault-proxy`) : la chaîne complète
jusqu'à l'agent réel a été exercée hors navigateur (§13). Ce qu'aucun essai n'a
encore fait : piloter cette chaîne depuis un vrai navigateur.
**Cible :** Chrome, Edge et Opera, Manifest V3, chargée non empaquetée.

Ce document dit trois choses : comment la charger, ce qu'elle peut et ne peut pas
faire, et ce qu'elle envoie où. Il est écrit pour être lu avant de lui faire
confiance.

---

## 1. Ce qu'elle est, et à quel titre

L'extension est le composant **le moins fiable** du système, et elle est écrite
pour l'être. Sa classe de confiance est `Browser`, la plus restreinte des trois
de `docs/design.md` §5.2 point 3.

Ce qu'elle ne fait pas, et ne fera jamais :

- **Elle ne voit jamais le mot de passe maître, le fichier-clé, ni la clé de
  récupération.** Il n'existe dans son code aucun champ où les saisir. Quand le
  coffre est verrouillé, elle demande à l'agent d'ouvrir **sa propre** fenêtre
  native, par un message qui ne porte aucun secret dans aucun sens
  (`docs/design.md` §7.1).
- **Elle ne peut pas énumérer les secrets du coffre.** `RevealSecret` est refusé
  à la classe `Browser` par construction
  (`crates/sidvault-proto/src/policy.rs`), précisément pour que compromettre
  l'extension ne livre pas le coffre. Le seul secret qu'elle puisse obtenir est un
  mot de passe, entrée par entrée, par `FillCredential` — un message que
  `policy.rs` réserve à sa classe et que l'agent n'honore qu'après avoir comparé
  l'origine lui-même.
- **Elle ne peut pas créer de coffre**, ni changer de mot de passe maître, ni
  gérer un keyslot, ni exporter quoi que ce soit.
- **Elle ne décide pas** si un remplissage est légitime. Elle observe la page,
  détermine *quel champ* remplir, et demande. C'est l'agent qui décide *s'il a
  le droit de répondre* (`docs/design.md` §6.1).

Ce qu'elle fait : afficher l'état du coffre, lister les entrées dont l'origine
correspond à l'onglet courant (métadonnées seules, jamais un secret), remplir un
formulaire **sur clic**, poser un code TOTP calculé par l'agent, et proposer
d'enregistrer un identifiant saisi sur un site qui n'en a pas encore.

---

## 2. Charger l'extension

Aucune étape de compilation. Un répertoire de l'extension est chargé tel
quel : ce que vous auditez est ce que le navigateur exécute.

Lequel dépend de comment SidVault est arrivé sur la machine. Si vous êtes
passé par l'installeur `.exe` ([`docs/installation.md`](installation.md)),
il a déjà déposé ce répertoire à `%ProgramFiles%\SidVault\extension` —
inutile de cloner le dépôt. Si vous travaillez depuis les sources, c'est le
répertoire `extension/` du dépôt.

**Edge**

1. `edge://extensions`
2. Activer **Mode développeur**
3. **Charger l'extension non empaquetée** → choisir le répertoire ci-dessus

**Chrome**

1. `chrome://extensions`
2. Activer **Mode développeur**
3. **Charger l'extension non empaquetée** → choisir le répertoire ci-dessus

Il n'y a **ni identifiant d'extension fixe, ni clé de signature, ni
`update_url`** : le navigateur attribue un identifiant à chaque installation, et
rien dans ce projet ne vise une boutique en ligne. Une conséquence pratique : le
manifeste de native messaging du §3 doit nommer l'identifiant que *votre*
navigateur a attribué, et il change si vous supprimez puis rechargez
l'extension.

### Déclarer l'identifiant

Une fois l'extension chargée, relevez l'identifiant que le navigateur lui a
attribué (32 lettres, visible dans `chrome://extensions`) et déclarez-le
auprès du relais : **SidVault → Paramètres → « Déclarer l'extension… »**,
collez-le, validez.

Windows affiche une invite UAC à ce moment-là, et ce n'est pas incident : le
manifeste d'hôte natif que cette action modifie vit sous
`%ProgramFiles%\SidVault`, que seuls les administrateurs peuvent écrire.
C'est précisément ce qui empêche un programme quelconque tournant sous votre
compte de déclarer sa propre extension au relais, puis de lui faire remplir
des identifiants pour elle sans qu'aucune élévation ne vous ait donné
l'occasion de refuser. Sans cette barrière, la liste d'autorisation du
manifeste ne protégerait plus rien : n'importe quel code de niveau
utilisateur pourrait s'y ajouter lui-même.

Refermez complètement le navigateur puis rouvrez-le après avoir déclaré :
Chrome et Edge ne relisent leur liste d'hôtes natifs qu'au démarrage.

L'équivalent en ligne de commande, depuis un terminal administrateur, est
`sidvault declarer-extension <identifiant>` — voir §13 pour ce chemin et pour
`install.ps1 -ExtensionId`, qui reste celui des sources.

Le raccourci **Alt+Maj+V** ouvre la fenêtre de l'extension pour l'onglet courant.
Il est équivalent à un clic sur l'icône, et c'est un geste utilisateur au même
titre (`docs/design.md` §6.3).

### Vérifier ce qui a été accordé

Dans la console de la page de la fenêtre :

```js
await chrome.permissions.getAll();
// { origins: [ "https://*/*" ], permissions: [ "activeTab", "nativeMessaging" ] }
```

C'est exactement ce que le §4 décrit, et rien de plus.

---

## 3. Ce qu'elle envoie, et où

### La seule sortie

```
fenêtre / script de contenu
        │  chrome.runtime.sendMessage   (interne au navigateur)
        ▼
service worker
        │  chrome.runtime.connectNative("ch.sidvault.proxy")   ← la seule sortie
        ▼
sidvault-proxy            (crates/sidvault-proxy — installation au §13)
        │  named pipe \\.\pipe\sidvault-<SID>
        ▼
sidvault-agent
```

**Aucun appel réseau, d'aucune sorte.** Pas de CDN, pas de police distante, pas
d'analytique, pas de vérification de mise à jour, pas de récupération de favicon.
Tout est embarqué dans le répertoire de l'extension. Trois choses le garantissent
plutôt que le promettre :

1. la politique de sécurité de contenu du manifeste, énoncée au §4 ;
2. `extension/tests/manifeste.test.js`, qui échoue si un fichier de l'extension
   contient `fetch`, `XMLHttpRequest`, `WebSocket`, `EventSource`,
   `importScripts`, `sendBeacon`, une balise pointant vers l'extérieur, un
   `@import`, une `url()` distante ou une `@font-face` ;
3. le même fichier de tests échoue si un `import` désigne autre chose qu'un
   fichier voisin — donc s'il existe une dépendance, quelle qu'elle soit.

### Le canal vers le relais

Le native messaging de Chrome transporte du **JSON** préfixé de sa longueur ;
c'est une contrainte du navigateur, pas un choix. Le pipe transporte du CBOR
(`docs/design.md` §5.3). La traduction est le travail du relais, et c'est **lui**
qui envoie le `Hello` du protocole, tient l'identifiant de corrélation CBOR et
relaie les événements poussés — pas l'extension.

Forme proposée, définie en un seul endroit (`extension/src/commun/protocole.js`) :

```json
→ { "pont": 1, "id": 7, "kind": "ListEntries", "args": { "origin": "https://exemple.fr" } }
← { "id": 7, "ok": true, "kind": "Entries", "entries": [ … ] }
← { "id": 7, "ok": false, "error": "VaultLocked" }
← { "event": "StateChanged", "state": "Locked" }          (sans « id » : événement)
```

Messages émis, et leur état côté agent :

| Message | Existe côté agent ? | Ouvert à `Browser` ? |
|---|---|---|
| `Status` | oui | oui |
| `ListEntries` | oui | oui |
| `RequestUnlockWindow` | oui | oui |
| `TotpCode` | oui | oui |
| `CreateEntry` | oui | oui |
| `UpdateEntry` | oui | oui (mais non employé — voir §9) |
| `FillCredential { origin, id, top_origin }` | **oui** | **réservé à `Browser`** |
| `OpenDesktopWindow` | **non — à écrire** | proposé |

`FillCredential` existe :
`sidvault_proto::message::FillArgs { origin, id, top_origin }`, réservé à la
classe `Browser` par `policy.rs` — les deux autres classes ne peuvent pas
l'envoyer, n'ayant aucune page dont déclarer l'origine — servi par
`sidvault_agent::actor::handle_fill_credential`, arbitré par
`sidvault_agent::origin`. **Toute sa valeur tient à ce que l'agent, et lui seul,
compare ces origines à celle de l'entrée stockée avant de répondre**, ce qu'il
fait avant même de déchiffrer le corps de l'entrée.

Les deux champs d'origine ne disent pas la même chose, et leur différence est
exactement ce que l'agent examine :

- `origin` — l'origine du **cadre** qui porte le formulaire à remplir ;
- `top_origin` — l'origine du **document de premier niveau**, celle que
  l'utilisateur lit dans sa barre d'adresse.

L'agent refuse dès qu'elles diffèrent : c'est `docs/design.md` §6.2 point 4,
règle 7 de `origin.rs`. Une origine de premier niveau **absente est refusée**,
jamais supposée égale à celle du cadre — la supposer offrirait un contournement
gratuit consistant à omettre le champ. Cette extension l'envoie donc toujours, et
ne peut pas produire ce cas : quand l'URL de l'onglet n'est pas disponible, elle
s'arrête avant d'émettre quoi que ce soit (§5, étape 3).

`OpenDesktopWindow` est le seul message encore inexistant. C'est le pendant de
`RequestUnlockWindow` : une extension ne peut pas lancer un processus, donc faire
apparaître la fenêtre de bureau ne peut être qu'une demande faite à l'agent —
sans charge utile, sans secret dans aucun sens, et que l'agent reste libre
d'ignorer. `docs/j2b-spec.md` §16 point 8 pose déjà la question de généraliser
`RequestUnlockWindow` en une demande à motif ; si c'est la voie retenue, ce
message disparaît au profit d'un motif.

### Les formes exactes, relues contre l'agent

Les structures de `sidvault-proto` sont la référence ; ce qui suit est le JSON
que le relais aura à traduire, champ par champ.

```json
FillCredential → { "origin": "https://exemple.fr",
                   "top_origin": "https://exemple.fr", "id": "0102…0f10" }
               ← { "kind": "Secret", "field": "Password",
                   "value": "<mot de passe>", "username": "camille" | null }

TotpCode       → { "id": "0102…0f10", "origin": "https://exemple.fr",
                   "top_origin": "https://exemple.fr" }
               ← { "kind": "Totp", "code": "123456", "seconds_remaining": 12 }

ListEntries    → { "folder": null, "tag": null, "search": null }
               ← { "kind": "Entries", "entries": [ /* EntrySummary */ ] }

CreateEntry    → { "id": null, "kind": "Login", "title": "exemple.fr",
                   "username": "camille" | null, "urls": ["https://exemple.fr"],
                   "folder": null, "tags": [],
                   "secret": { "password": "…", "note": null, "totp": null } }
               ← { "kind": "EntrySaved", "entry_id": "0102…0f10" }
```

**`entry_id`, et non `id`, et ce n'est pas cosmétique.** Une rédaction
antérieure nommait ce champ `id`. Or `id` est déjà pris au niveau de la trame du
pont : c'est l'identifiant de corrélation par lequel `transport.js` rattache une
réponse à la requête qui l'attend. Les deux ne peuvent pas posséder le même nom
— et c'est la corrélation qui gagne, sans quoi la réponse serait tout simplement
inacheminable. L'identifiant de l'entrée créée voyage donc sous `entry_id`.
Aucun code ne lisait ni l'un ni l'autre au moment où l'écart a été constaté,
donc rien n'était cassé ; c'est exactement le genre de collision qui ne se
manifeste que le jour où quelqu'un s'y fie.

La réponse à `FillCredential` est `Response::Secret(RevealedSecret)`, la même
qu'à `RevealSecret`, avec `username` renseigné pour ce message-là seulement — pas
une variante dédiée, parce qu'ajouter une variante à l'énumération casserait la
compilation des clients existants. Le mot de passe est donc dans `value`. Cette
extension lit `value`, et une rédaction antérieure lisait un champ `password` qui
n'existe pas : le genre d'écart qui ne se voit qu'à l'intégration.

`SecretText` est `#[serde(transparent)]` sur `String` : sur le fil, c'est une
chaîne, et le relais n'a rien de particulier à en faire.

### Trois désaccords trouvés en relisant l'agent, et ce qui en a été fait

**1. `ListEntries` n'a aucun champ d'origine.** Une rédaction antérieure de cette
extension en envoyait un et supposait un filtrage côté agent, rangeant tout le
reste dans « voisines » : à la première intégration, la fenêtre aurait affiché le
coffre entier sous ce libellé. Corrigé du côté de l'extension : elle envoie les
trois champs que `ListArgs` définit et trie elle-même (§8).

~~Le coût reste réel et n'est pas réparable ici : l'agent renvoie les
métadonnées de **toutes** les entrées du coffre — titres, noms d'utilisateur,
URLs — au composant le moins fiable du système, à chaque ouverture de la fenêtre.
Un champ `origin` sur `ListEntries`, filtré côté agent, réduirait cet inventaire
à ce que la page concerne. C'est demandé au §12 plutôt que simulé ici.~~ **Fait**
(§12) : `ListArgs` porte `origin`, et `sidvault_agent::actor::handle_list_entries`
filtre lui-même — exact ou voisin, étiqueté sur `EntrySummary::origin_match`. Le
tri décrit ci-dessus (`classerEntrees`, envoi des trois champs d'origine) n'a pas
disparu pour autant : `argsListe` (`extension/src/arriere-plan/service.js`) y
ajoute désormais un quatrième champ, `origin`, et `classerEntrees` continue de
trier ce que l'agent renvoie — correctement, qu'il ait déjà filtré ou non.

**2. `UpdateEntry` est un remplacement complet, pas une mise à jour partielle.**
`sidvault_agent::actor::handle_upsert` reconstruit l'entrée entière depuis le
`EntryDraft` reçu, corps secret compris. Une extension qui enverrait
`secret: { password, note: null, totp: null }` écraserait donc **la note et la
graine TOTP** de l'entrée — et elle ne peut pas les préserver en les renvoyant,
puisque ce sont des secrets et que `RevealSecret` lui est refusé. `EntrySummary`
ne porte même pas de quoi savoir si une note existe : seul `has_totp` est exposé.

Conséquence tirée : **l'extension ne modifie aucune entrée existante.** Voir §9.

**3. Un refus d'origine est indistinguable des cinq autres refus.** L'agent rend
`ClientNotAllowed` pour ses six raisons de refus — origine illisible, origine non
HTTPS, entrée sans URL exploitable, origine différente, cadre d'origine tierce,
origine de premier niveau non déclarée — afin qu'une page hostile ne cartographie
pas la règle par essais successifs. Le texte affiché par
l'extension le dit donc comme tel : il nomme la cause la plus probable en
précisant que c'est une probabilité, au lieu de rendre le texte général de
`ClientNotAllowed` (« l'agent refuse cette opération à une extension »), qui
serait faux ici.

### L'interdiction des iframes tierces est appliquée des deux côtés

**Ce paragraphe disait le contraire, et il avait cessé d'être vrai.** Il
énonçait que `FillCredential` ne portait aucun champ où dire qu'un formulaire se
trouve dans une iframe, et que l'interdiction du §6.2 point 4 de
`docs/design.md` reposait donc sur l'extension seule.

`FillArgs` porte désormais **deux** origines : `origin`, celle du cadre qui
contient le formulaire, et `top_origin`, celle du document de premier niveau —
celle que l'utilisateur lit dans sa barre d'adresse. L'agent refuse dès qu'elles
diffèrent, avant même de comparer aux URLs enregistrées, et le refus est nommé
`FillRefusal::ThirdPartyFrame` dans son journal.

La garde de l'extension **reste en place** et n'est pas devenue redondante. Elle
évite d'émettre une demande qui serait refusée, ce qui est une correction et non
une défense : une requête qu'on n'aurait jamais dû envoyer est un défaut même
quand elle est rejetée. Mais elle n'est plus la seule barrière, et c'est la
différence qui compte — une extension compromise ne peut plus remplir dans une
iframe tierce en se contentant de sauter sa propre vérification.

L'extension calcule `top_origin` dans son service worker, depuis l'URL de
l'onglet, et jamais depuis un contenu que la page contrôle. `origin`, lui, ne
peut venir que du cadre lui-même — `sender.origin`, que Chrome remplit. Une
`top_origin` absente est **refusée** par l'agent, jamais supposée égale à celle
du cadre : la supposer offrirait le contournement consistant à omettre le champ.

**Et cela vaut désormais pour le code à usage unique aussi.** `TotpCode` porte les
deux mêmes origines, le service worker les remplit de la même façon, et l'agent
leur applique le même verdict pour la classe `Browser` (`docs/design.md` §6.2
point 6). C'était le dernier endroit où une moitié de la défense vivait seule dans
l'extension : le registre d'autorisations (§6) contraint les cadres d'une page,
jamais un client qui parlerait au relais à sa place, et le message ne portant
alors qu'un identifiant d'entrée, l'agent rendait un code sans rien vérifier.
`ListEntries` livrant déjà l'inventaire à la même classe, ce chemin donnait le
second facteur de chaque entrée du coffre. Un code périme en trente secondes,
mais c'est lui — et non la graine — qui sert à se connecter.

Le faux agent de développement (`transport-factice.js`) applique les deux
contrôles par **le même code** (`refusDOrigine`), pour la même raison que l'agent :
deux copies du même contrôle sont le meilleur moyen de les laisser diverger.

### Ce qui n'est jamais envoyé

Le mot de passe maître, les octets du fichier-clé, la clé de récupération, une
graine TOTP, et **un domaine enregistrable pré-calculé**.

Ce dernier point demande une phrase de plus, parce que sa justification a changé
sans que la règle bouge. **Aucune Public Suffix List n'existe dans SidVault, ni
dans l'extension ni dans l'agent, et il n'en existera pas** : `docs/design.md`
§6.2 point 1 a été amendé et prescrit désormais l'égalité exacte de l'hôte,
précisément parce qu'une liste de suffixes embarquée serait figée au jour de la
compilation dans un produit qui s'interdit tout appel réseau, et qu'une liste
périmée se trompe silencieusement du côté permissif. Personne n'attend donc un
domaine enregistrable de personne.

Ce qui reste vrai, et qui est la vraie raison : ce canal transporte des **faits**
que le navigateur rapporte — l'origine d'un onglet, celle d'un cadre — et jamais
une **conclusion** calculée par le composant le moins fiable du système. Un
domaine dérivé, un verdict de correspondance, un « j'ai déjà vérifié » : aucun n'a
de champ où s'écrire, et n'en aura pas. La décision appartient à l'agent, qui
recalcule tout (`docs/design.md` §6.1, §7.1).

### Le manifeste d'hôte, quand le relais existera

Le relais devra être déclaré au navigateur par un manifeste d'hôte, sous le nom
`ch.sidvault.proxy`. C'est l'affaire de l'installeur (jalon J5) ; il est décrit
ici pour que le contrat soit lisible d'un seul côté.

```
HKCU\Software\Google\Chrome\NativeMessagingHosts\ch.sidvault.proxy      (Chrome)
HKCU\Software\Microsoft\Edge\NativeMessagingHosts\ch.sidvault.proxy     (Edge)
```

La valeur par défaut de la clé pointe vers un fichier JSON portant
`allowed_origins: ["chrome-extension://<identifiant attribué>/"]`.

**Tant que ce manifeste n'existe pas, l'extension le dit.** Elle n'invente rien
et ne retombe sur rien : la fenêtre affiche « Le relais sidvault-proxy n'est pas
installé. Sans lui, l'extension ne peut joindre l'agent : rien n'est rempli, et
rien n'est deviné. »

Le relais existe désormais. Comment l'installer et le déclarer : §13.

---

## 4. Permissions, une par une

```json
"permissions": ["nativeMessaging", "activeTab"]
```

**`nativeMessaging`** — seul canal autorisé entre une extension et un binaire
local. Sans lui, rien ne parle au relais, donc rien ne parle à l'agent. Non
contournable.

**`activeTab`** — donne, au moment où l'utilisateur ouvre la fenêtre de
l'extension et **pour ce seul onglet**, l'adresse de l'onglet et le droit de lui
envoyer un message. L'adresse de l'onglet est la seule source d'origine admise
(`docs/design.md` §6.2 point 3). Ce que `activeTab` évite : `tabs`, qui donnerait
l'adresse de tous les onglets en permanence, et `host_permissions`, qui donnerait
un accès permanent aux pages au lieu d'un accès lié à un geste.

### Ce qui n'est pas demandé, et pourquoi

| Permission | Pourquoi elle est écartée |
|---|---|
| `<all_urls>` | Le remplissage exige https (`docs/design.md` §6.2 point 2). `http:`, `file:`, `ftp:` n'ont rien à y faire. |
| `host_permissions` | Le seul accès aux pages est celui du script de contenu déclaré, plus `activeTab` sur geste. |
| `tabs` | `activeTab` couvre le seul onglet utile, au seul moment utile. **S'abonner à `chrome.tabs.onUpdated` et `chrome.tabs.onRemoved` n'exige pas cette permission** : sans elle, l'événement arrive privé de `url`, `title` et `favIconUrl`, et c'est tout ce qu'elle changerait ici — le service worker ne lit que le numéro d'onglet et l'état du chargement (§9). Vérifié en pilotant : avec `["nativeMessaging", "activeTab"]` pour tout manifeste, les deux abonnements existent et se déclenchent, et l'objet reçu ne porte que `{ status }`. |
| `scripting` | Le script de contenu est déclaré statiquement : rien n'a besoin d'injecter du code à l'exécution. La demander ouvrirait la capacité d'exécuter du code arbitraire dans une page depuis le service worker, sans qu'aucune fonction l'exige. |
| `webNavigation` | Aurait servi à énumérer les cadres d'un onglet. Le cadre principal est toujours `frameId: 0`, et le §6 explique comment les cadres de même origine sont atteints sans énumération. |
| `storage` | Rien n'est persisté. Le transport de démonstration (§7) vit dans une variable du service worker et disparaît avec lui, ce qui garantit qu'il ne peut pas rester allumé sans qu'on l'ait rallumé à la main. La proposition d'enregistrement en attente (§9) vit au même endroit et pour la même raison, en plus forte : elle porte un mot de passe en clair, et `chrome.storage.local` l'écrirait sur le disque. Un test échoue si `chrome.storage`, `localStorage`, `sessionStorage` ou `indexedDB` apparaît dans un fichier de l'extension. |
| `clipboardWrite` | Le presse-papiers d'un gestionnaire de mots de passe exige les marqueurs Win32 d'exclusion de l'historique (`docs/design.md` §7.4), qu'aucune API web ne sait poser. La copie reste l'affaire de l'agent et de la fenêtre de bureau. |
| `alarms`, `cookies`, `downloads`, `management`, `debugger`, `webRequest` | Aucun usage. |

### Le script de contenu, qui est la demande la plus large

```json
"content_scripts": [{ "matches": ["https://*/*"], "all_frames": true, "run_at": "document_idle" }]
```

C'est la permission la plus large de cette extension, et elle est exigée par une
fonction précise : **la proposition d'enregistrement doit voir une soumission de
formulaire que l'utilisateur n'a pas annoncée en cliquant sur l'icône.** Sans
script déclaré, il n'y aurait rien pour l'observer. Le choix est donc entre cette
portée et l'abandon d'une exigence explicite du propriétaire du projet.

Ce que le script fait au chargement d'une page : il pose des écouteurs, et
s'arrête là. Aucun balayage, aucun calcul d'origine, aucun message spontané, et
**jamais** de remplissage. Il n'interroge notamment pas le service worker pour
savoir s'il y a une invite à afficher : ce serait un message par page https
chargée, donc un réveil du service worker sur chaque page visitée. C'est le
service worker qui parle le premier, et seulement quand il a quelque chose à dire
(§9).

### Politique de sécurité de contenu

```
default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self';
font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none';
form-action 'none'; frame-src 'none'; child-src 'none'; media-src 'none';
manifest-src 'none'; worker-src 'self'
```

Tout est fermé par défaut ; chaque directive rouverte l'est vers `'self'`, c'est-à-dire
les fichiers de cette extension et rien d'autre. `connect-src 'none'` interdit
`fetch`, `XMLHttpRequest`, WebSocket et `EventSource` : aucun appel réseau n'est
possible depuis les pages de l'extension, même par accident. Ni `unsafe-inline`,
ni `unsafe-eval`, ni `wasm-unsafe-eval`, ni aucune source distante.

C'est la politique la plus stricte que Manifest V3 accepte : `script-src 'self'`
est le minimum qu'il impose, et tout le reste est refermé.

---

## 5. Ce que fait le remplissage, dans l'ordre

1. L'utilisateur ouvre la fenêtre de l'extension (clic sur l'icône, ou
   **Alt+Maj+V**). C'est ce geste qui accorde `activeTab`.
2. La fenêtre lit l'adresse de l'onglet par `chrome.tabs.query`, et la transmet
   au service worker. **Cette adresse vient d'une API du navigateur, jamais
   d'une page.** Ni `document.domain`, ni le texte d'un lien, ni un
   `postMessage` n'entrent dans ce calcul.
3. Le service worker en tire l'origine canonique — schéma, hôte en punycode,
   port — et refuse tout ce qui n'est pas https.
4. Il demande à l'agent les métadonnées des entrées, en déclarant cette
   origine sur `ListEntries` (§3) : l'agent ne rend plus que les entrées
   exactes et voisines, étiquetées comme telles. Le service worker les range
   malgré tout en deux paniers avec `classerEntrees`, qui recalcule le même
   tri à partir des URLs brutes (§8) — un repli qui reste correct, et sert
   aussi au transport de démonstration.
5. Il sonde la page pour savoir si un remplissage a une cible. Le sondage ne
   remplit rien et ne renvoie **aucune valeur de champ** — seulement quels rôles
   ont été trouvés.
6. L'utilisateur clique **Remplir** sur une entrée.
7. Le service worker ouvre une **autorisation** — une entrée, un genre, un onglet,
   une origine, un seul usage, dix secondes — et envoie aux cadres un message qui
   dit « tu peux réclamer de quoi remplir l'entrée *id* ». **Ce message ne porte
   aucun secret** ; il n'a même aucun champ où en écrire un (§6).
8. Le cadre qui est à la fois **autorisé** (son origine est celle du document de
   premier niveau) et **capable** (il a les champs) réclame le secret par
   `chrome.runtime.sendMessage`. Les autres se taisent, et n'ont rien reçu à
   taire.
9. Le service worker vérifie la réclamation contre son autorisation — jeton,
   entrée, genre, onglet, origine du cadre telle que **le navigateur** la rapporte
   — puis envoie `FillCredential { origin, id, top_origin }`. L'agent compare et
   répond, ou refuse.
10. Le mot de passe reçu traverse une variable locale et repart comme **réponse à
    la réclamation** : Chrome ne route une réponse que vers l'expéditeur de la
    demande, donc il atteint exactement un cadre. Il est posé dans le champ, et la
    référence disparaît avec la portée de la fonction. **Rien ne le met en cache,
    rien ne le journalise, aucune variable de module ne le retient.**
11. La fenêtre apprend ce qui a été rempli — jamais ce qui a été écrit.

Le code TOTP suit exactement le même chemin, pour la même raison : c'est le code,
et non la graine, qui sert à se connecter (`docs/design.md` §6.2 point 6). Et
depuis que ce point est implémenté côté agent, il suit le même chemin **jusque
dans ce qu'il déclare** : la demande `TotpCode` porte les deux origines, remplies
comme celles d'un remplissage — `top_origin` depuis l'URL de l'onglet, `origin`
depuis `sender` — et l'agent la refuse si elles ne conviennent pas. Le service
worker n'est donc plus le seul à tenir cette règle pour le second facteur.

### Les mots de passe et la console

Aucun fichier de l'extension n'écrit dans la console. Pas un `console.log`, pas
un `console.error`. C'est vérifié par un test, parce qu'un journal ajouté un jour
de débogage est exactement la façon dont cette règle se casse. Les échecs sont
des **codes**, traduits en français par une table ; un code venu d'une réponse
n'est jamais recopié dans le texte affiché.

---

## 6. Les cadres, et comment la règle est appliquée

`docs/design.md` §6.2 point 4 interdit tout remplissage dans une iframe d'origine
tierce. Voici où cette règle vit, concrètement.

Le service worker calcule l'origine depuis l'adresse de l'**onglet**, c'est-à-dire
depuis le document de premier niveau, et l'annonce dans son message. Chaque cadre
compare cette origine annoncée à sa propre `location.origin` — valeur fournie par
le navigateur, que la page ne peut pas modifier. Un cadre d'origine tierce ne
correspond pas, et **ne remplit rien**.

`location.origin` et non `document.domain` : une page peut relâcher
`document.domain` pour se faire passer pour un voisin, et `location.origin`
l'ignore. C'est la raison pour laquelle `document.domain` n'apparaît nulle part
dans le code de cette extension.

**Le silence est ici un choix de protocole.** Un message envoyé à un onglet sans
préciser de cadre parvient à tous ses cadres, et le navigateur ne délivre que la
première réponse reçue. Un cadre qui répondrait « je n'ai rien » gagnerait donc
la course contre celui qui a de quoi faire. Un cadre ne répond donc que s'il est
autorisé **et** capable ; il se tait sinon. Le service worker interroge d'abord
`frameId: 0`, puis, si ce cadre se tait, tous les cadres — et le seul qui réponde
est alors autorisé et capable. Cela évite d'énumérer les cadres, donc la
permission `webNavigation`.

Une passe de **diagnostic** ferme la boucle : quand personne n'a agi, elle fait
parler les cadres qui se sont tus **pour cause d'origine tierce et qui portent
réellement un formulaire**. C'est ainsi que l'utilisateur apprend quelle origine
réclame ses identifiants, sans qu'un cadre publicitaire quelconque fasse dire à
l'extension qu'un formulaire est ailleurs.

**Vérifié en pilotant un vrai Edge, sur la forme précédente du protocole** : sur
une page servie par `https://127.0.0.1:8443` portant une iframe servie par
`https://127.0.0.1:8444` — deux origines différentes, ports différents — le
remplissage est refusé avec « Le formulaire se trouve dans un cadre d'origine
tierce. SidVault refuse d'y remplir. L'origine qui réclame ces identifiants est
https://127.0.0.1:8444. » Sur la même page portant une iframe de **même** origine,
le remplissage aboutit dans les champs du cadre. Ce que cette séance a établi vaut
toujours — la garde d'origine du script de contenu, le texte du diagnostic et le
sous-cadre de même origine n'ont pas changé de comportement — mais elle est
antérieure au renversement décrit ci-dessous, et ne l'a donc pas exercé.

### Le secret est réclamé, jamais diffusé — et c'était l'inverse

**Ce paragraphe corrige un défaut de la première version, trouvé en auditant ce
fichier-ci contre le code.** L'envoi « à tous les cadres » décrit ci-dessus
servait à *tous* les messages du service worker vers la page, y compris celui qui
portait le mot de passe. La conséquence était mécanique : dès que le cadre
principal ne pouvait pas agir — un formulaire dans une iframe, une page sans
champ — l'identifiant en clair partait vers le script de contenu de **chaque**
cadre de l'onglet, cadres d'origine tierce compris.

Rien n'y était rempli : la garde d'origine refusait, et le monde isolé empêche les
scripts de la page de lire ce que reçoit le script de contenu. Ce n'était donc pas
directement exploitable. Mais le secret était recopié dans autant de contextes
d'exécution qu'il y avait de cadres, attachés à des origines que le propriétaire du
coffre n'a jamais visées, alors que `docs/design.md` §6.2 point 4 exige qu'un cadre
tiers ne soit **pas mêlé à l'affaire**. C'est aussi une forme de défaut qui a
produit de vraies vulnérabilités chez de vrais gestionnaires de mots de passe, et
elle n'avait pas à survivre à une publication.

La correction renverse le sens de circulation :

1. le service worker envoie une **autorisation sans secret** — « tu peux réclamer
   de quoi remplir l'entrée *id* » — avec l'origine attendue, le genre de secret,
   l'identifiant de l'entrée et un jeton. Ce message peut être diffusé sans
   dommage : il ne contient rien qui vaille d'être volé ;
2. seul le cadre **autorisé et capable** réagit, et il réagit en *réclamant* le
   secret au service worker ;
3. le service worker revérifie tout — le jeton, l'entrée, le genre, l'onglet, et
   l'origine du cadre **telle que le navigateur la rapporte**, jamais telle que le
   message la revendique — puis interroge l'agent et rend le secret **en réponse à
   cette réclamation**. Chrome ne route une réponse que vers l'expéditeur : le
   secret atteint exactement un cadre ;
4. le cadre remplit et rend compte de **ce qui a été rempli**, jamais de ce qui a
   été écrit.

Ce que cela déplace : le service worker devient une surface qu'une page peut
interroger. Sans garde, ce serait un oracle à secrets. La garde est un registre
d'autorisations délibérément étroit
(`extension/src/arriere-plan/autorisations.js`) : **une** entrée — celle du clic,
et pas une autre —, **un** genre, **un** onglet, **une** origine, **un seul
usage**, et **dix secondes**. Une réclamation qui sort de ce cadre est refusée
avant que l'agent ne soit dérangé, et le refus est nu : le cadre n'apprend pas
lequel des contrôles a joué, ce qui l'empêche de cartographier la règle par essais
successifs — la même prudence que celle de l'agent sur ses quatre raisons de refus
d'origine.

Le choix de la durée mérite d'être dit : dix secondes, parce que l'échange couvert
est entièrement local et que le transport considère de son côté le relais muet au
bout de dix secondes. Une autorisation qui vivrait plus longtemps ne couvrirait
qu'un échange déjà abandonné.

**Deux gardes valent mieux qu'une, et la première n'est pas redondante.** Le
script de contenu compare toujours lui-même l'origine annoncée à sa
`location.origin` et refuse avant de réclamer quoi que ce soit. Le service worker
revérifie ensuite l'origine du réclamant. La première garde évite d'émettre une
demande qui serait refusée — une requête qu'on n'aurait jamais dû envoyer est un
défaut même quand elle est rejetée — et la seconde tient si la première est
sautée.

**Ce qui rend le retour du défaut structurellement impossible**, plutôt que
seulement déconseillé : tous les messages vers la page sont construits par un seul
module (`extension/src/arriere-plan/vers-la-page.js`), qui ne connaît que les
**quatre** sujets sans secret et n'a, pour chacun, que des champs nommés et
contraints — une origine https canonique, un identifiant d'entrée de 32 chiffres
hexadécimaux, un jeton, un genre. Un champ surnuméraire glissé par un appelant
n'est pas recopié : il n'existe nulle part dans le gabarit. Et
`chrome.tabs.sendMessage` n'est nommé qu'à un seul endroit de toute l'extension,
dans la fonction qui passe par ce module.
`extension/tests/vers-la-page.test.js` lit la source et échoue si l'une de ces
deux propriétés cesse d'être vraie ; `extension/tests/remplissage.test.js` et
`extension/tests/proposition.test.js` fouillent, à chaque test, tout ce qui a été
passé à `chrome.tabs.sendMessage` à la recherche du mot de passe.

Le quatrième sujet est `propositionEnAttente`, le réveil de l'invite
d'enregistrement sur la page qui suit une connexion (§9). **Son gabarit n'a aucun
champ**, ce qui en fait le plus étroit des quatre : il dit qu'une proposition
attend dans cet onglet, et rien de plus. Ce qu'il faut à l'invite — l'origine où le
mot de passe a été saisi, le nom d'utilisateur relevé alors — part en **réponse** à
la réclamation du cadre de premier niveau, exactement comme un secret de
remplissage, et pour la même raison : une réponse ne va qu'à l'expéditeur. Le mot
de passe, lui, ne part nulle part.

**Le sous-cadre de même origine continue de se remplir.** C'était le cas que la
diffusion servait, et le perdre aurait été une régression : quand le cadre
principal se tait, l'autorisation est diffusée, et le sous-cadre de même origine
la prend. Il a son test à lui.

### Ce que le renversement donne dans un vrai navigateur

Piloté dans **Edge 151** (`Edg/151.0.4129.86`), extension chargée non empaquetée,
transport de démonstration, sur les pages https locales du §11. `chrome.tabs.sendMessage`
a été enveloppé dans le service worker pour journaliser **tout** ce qui part vers
un cadre, et un mouchard a été posé dans le monde isolé de chaque cadre pour voir
ce qu'il reçoit et ce qu'il obtient s'il réclame.

| Situation | Ce qui a été observé |
|---|---|
| Formulaire dans le cadre principal | Rempli. Un seul envoi vers la page, `{ frameId: 0 }`, portant `autoriserRemplissage` et rien d'autre — aucune diffusion. |
| Formulaire dans un sous-cadre de même origine | Rempli **dans le sous-cadre**. Deux envois : `frameId: 0`, puis la diffusion. Les deux ne portent que l'autorisation. |
| Formulaire dans un cadre `https://127.0.0.1:8444` sous une page `https://127.0.0.1:8443` | Refusé, l'origine tierce nommée à l'utilisateur. Le cadre tiers a reçu exactement deux messages — l'autorisation, puis le diagnostic — **et aucun secret**. Ses champs sont restés vides. |
| Ce même cadre tiers réclamant quand même, avec le vrai jeton | `{ ok: false }`. De même en réclamant une autre entrée, et en réclamant un code TOTP au lieu d'un identifiant. |
| Un cadre de **même** origine réclamant après le remplissage | `{ ok: false }` : l'autorisation était révoquée. |
| Un jeton jamais émis | `{ ok: false }`. |

Dans le journal complet de la séance, le mot de passe n'apparaît **dans aucun**
message passé à `chrome.tabs.sendMessage`, et la console du service worker est
restée vide — aucune entrée, aucune exception.

**Une chose que ce pilotage montre et qu'il faut dire clairement** : l'autorisation
est liée à une **origine**, pas à un cadre particulier. Un cadre de même origine
que le document de premier niveau — le cadre principal lui-même, ou une iframe du
même site — peut donc réclamer le secret pendant la fenêtre de dix secondes, et le
premier qui réclame l'obtient (une seule fois). C'est délibéré et c'est la seule
forme possible : le service worker ne sait pas d'avance quel cadre porte le
formulaire, et l'apprendre exigerait la permission `webNavigation` qu'il refuse de
demander. Ce n'est pas un affaiblissement par rapport à l'ancienne forme, qui
livrait le secret à **tous** les cadres, tierces origines comprises, sans même
qu'ils le demandent. La frontière est donc l'origine que l'utilisateur lit dans sa
barre d'adresse, appliquée trois fois : par le script de contenu, par le registre
du service worker, et par l'agent.

Le contrôle qui rend ces refus non vides a été fait dans la même séance : un
mouchard posé dans un cadre de la **bonne** origine que le script de contenu laisse
muet — le cadre principal de la page à cadre tiers, qui n'a aucun champ — réclame
et **obtient** le mot de passe exact, puis se fait refuser au second essai. Le refus
du cadre tiers vient donc bien de son origine, et non d'une panne du chemin.

**Limite du navigateur, pas du code :** un formulaire logé dans une racine
fantôme **fermée** est inaccessible à un script de contenu. Il n'y a aucun moyen
d'y entrer, et l'extension ne le prétend pas.

---

## 7. Développer sans relais : le transport de démonstration

`sidvault-proxy` n'existe pas. Pour que l'extension soit vérifiable de bout en
bout malgré cela, tout ce qui sort passe par un seul module —
`extension/src/arriere-plan/transport.js`, le seul fichier qui nomme
`chrome.runtime.connectNative` — et un faux agent en mémoire peut en prendre la
place.

**Ce n'est pas un bouchon silencieux**, et trois choses s'y opposent :

- il ne s'active que sur un clic explicite sur **Démonstration** dans la fenêtre ;
- il vit dans une variable du service worker, donc il disparaît quand celui-ci
  s'arrête : il ne peut pas rester allumé sans qu'on l'ait rallumé ;
- la fenêtre porte un bandeau tant qu'il est actif : « Transport de démonstration
  actif. Aucun agent réel n'est joint et les entrées affichées sont inventées. »

Le faux agent ne contient **aucun** mot de passe maître, fichier-clé, clé de
récupération ni graine TOTP : il n'en a pas besoin, et les y écrire donnerait
l'exemple inverse de celui que tient le reste de cette extension. Il imite en
revanche délibérément trois comportements de l'agent : `FillCredential` ne répond
que sur une origine exactement égale ; `ListEntries`, quand une origine est
déclarée, ne rend plus que les entrées exactes et voisines — étiquetées comme
telles — exactement comme `sidvault_agent::actor::handle_list_entries` ; et sans
origine déclarée, il rend le coffre entier, comportement inchangé.

Pour repasser au transport réel : cliquer **Quitter la démo**, ou simplement
laisser le service worker s'arrêter.

---

## 8. Exactitude de l'origine, et le tri des candidats

`docs/design.md` §6.2 énonçait deux règles qui ne disaient pas la même chose : le
point 1 prescrivait une comparaison sur le **domaine enregistrable** (eTLD+1) via
la Public Suffix List, le point 5 « correspondance exacte ou silence ».
**Le point 1 a depuis été amendé** et prescrit l'égalité exacte de l'hôte : les
deux points disent maintenant la même chose, et ce paragraphe n'a plus de
désaccord à rapporter — seulement une concordance à trois.

**L'agent et l'extension appliquent tous deux l'exactitude**, et cette
concordance n'est pas une coïncidence : `crates/sidvault-agent/src/origin.rs`
compare l'hôte entier, pour les raisons que le document énonce désormais lui-même
— une Public Suffix List embarquée serait un fichier figé au jour de la
compilation dans un produit qui s'interdit tout appel réseau, une liste périmée se
trompe silencieusement du côté permissif, et accepter un sous-domaine non
enregistré donnerait le mot de passe à quiconque en obtient un. **Aucune Public
Suffix List n'existe dans SidVault, d'aucun côté.**

S'y ajoute, du côté de l'extension, une raison qui n'existe pas côté agent : elle
n'a pas le droit d'envoyer un domaine enregistrable pré-calculé
(`docs/design.md` §7.1), et `FillArgs` n'a aucun champ où l'écrire. La
distinction tient à ceci : `FillArgs` transporte des **faits** observables par
le navigateur — l'origine du cadre, celle du document de premier niveau — et
jamais une **conclusion** calculée par le client. L'agent accepte les premiers
comme des affirmations à vérifier ; il n'accepterait pas la seconde, qui
déplacerait la décision de sécurité vers le composant le plus exposé.

Quatre règles de `origin.rs` ont été reprises telles quelles dans l'extension,
pour qu'elle ne propose pas ce que l'agent refusera ni l'inverse : égalité exacte
de l'hôte ; port par défaut du schéma traité comme le même port ; retrait d'un
point final unique ; refus d'une URL stockée sans schéma explicite. Les vecteurs
adverses du tableau de `origin.rs` sont rejoués par
`extension/tests/origine.test.js`, dans les deux sens — ce qui doit être refusé,
et ce qui doit être proposé.

**Un écart subsiste, et il est correct.** Le tableau adverse de l'agent range
`https://evil.net@github.com` du côté hostile ; l'extension, elle, en tire
`https://github.com` et propose le remplissage. Les deux ont raison, parce qu'ils
ne reçoivent pas la même chose : pour l'agent, cette chaîne est une **origine
déclarée**, et une origine ne porte pas d'identifiant d'utilisateur — l'analyser
laxistement serait la faille. Pour l'extension, c'est l'**URL de l'onglet**, dont
le navigateur a déjà établi que l'origine réelle est `github.com`, `evil.net`
n'étant qu'un nom d'utilisateur. La table d'asymétrie en tête de `origin.rs`
énonce déjà ce principe ; ce cas en est l'illustration.

### Le tri, et le panier des voisines

`ListEntries` porte un champ `origin` (§3), et l'agent ne rend plus, pour un
onglet remplissable, que les entrées exactes et voisines. Le tri a néanmoins
toujours lieu dans l'extension : `classerEntrees` recalcule la même
classification à partir des URLs brutes que l'agent a renvoyées, ce qui reste
correct même sur un résultat déjà filtré, et sert de repli complet au
transport de démonstration.

- `exactes` — ce que l'agent acceptera de remplir. Bouton **Remplir**.
- `voisines` — un sous-ensemble strict du reste : les entrées dont l'hôte a un
  rapport visible avec celui de la page, c'est-à-dire un suffixe à la frontière
  d'une étiquette, ou le même hôte sur un autre port ou un autre schéma.
  Affichées sous « *n* entrées voisines, non proposées », avec leur URL, sans
  bouton de remplissage.
- tout le reste — ignoré, et pas affiché.

La relation de voisinage n'autorise rien, ne sort jamais de l'extension, et n'est
**pas** un domaine enregistrable : aucune Public Suffix List n'est consultée, donc
`exemple.co.uk` et `autre.co.uk` n'y sont pas voisines. Elle existe pour qu'une
entrée que l'utilisateur croyait valable soit visible avec sa vraie URL au lieu de
disparaître sans explication — le cas typique étant une entrée enregistrée sur
`https://guichet.exemple.fr` alors que la page est `https://exemple.fr`, ou une
entrée dont l'URL a été importée sans schéma.

L'amendement de `docs/design.md` §6.2 point 1 a eu lieu : le document liant
prescrit désormais l'égalité exacte de l'hôte, ce que les deux composants
appliquaient déjà. Il n'y a plus rien à demander de ce côté.

---

## 9. La proposition d'enregistrement

Exigence explicite du propriétaire du projet, spécifiée par `docs/design.md` §6.5.

Le script de contenu détecte la soumission — l'événement `submit`, et les
soumissions « molles » des applications monopage, par disparition du champ de mot
de passe après un Entrée ou un clic sur un bouton —, relit les champs, et **confie
aussitôt son observation au service worker**. C'est le service worker qui affiche
l'invite, sur la page où l'utilisateur se trouve alors.

**Rien n'est enregistré sans un clic.** L'invite est renvoyable (« Pas
maintenant »), et ce refus efface sur-le-champ ce que le service worker retenait.

L'invite est rendue dans une racine fantôme **fermée** : la page ne peut pas la
restyler pour la faire ressembler à autre chose, et ses styles ne peuvent pas
déborder sur la page. Les styles sont posés par la propriété `style` des éléments
(CSSOM), jamais par une balise `<style>` ni un attribut `style`, de sorte que la
politique de sécurité de contenu de la page ne peut pas la faire disparaître.

### L'invite mourait avec la page, et c'est ce que ce jalon corrige

**Le défaut, rapporté par le propriétaire du coffre après sa première connexion
réelle** : « quand je me login ça me met direct sur la page suivante donc j'ai pas
le temps d'enregistrer le mot de passe ». L'invite n'apparaissait jamais sur une
connexion ordinaire.

La cause n'était pas la capture, qui était juste : les champs existent encore
pendant l'événement `submit`, et ils étaient bien relus là. C'était ce qui suivait.
Le script de contenu remettait l'invite à un tour de boucle plus tard
(`setTimeout(…, 0)`), puis interrogeait le service worker pour savoir s'il fallait
proposer. À cet instant la page a déjà navigué : le script de contenu est détruit,
et l'invite meurt avec lui. Elle ne pouvait paraître que sur les rares connexions
qui ne changent pas de page.

**Cela ne se corrige pas en allant plus vite.** Une navigation ne se bloque pas de
façon fiable — `beforeunload` ne permet qu'un dialogue du navigateur, l'utilisateur
peut l'ignorer, et retarder la connexion de quelqu'un pour lui poser une question
serait un remède pire que le mal. Ce qui doit survivre à la page, c'est
l'observation.

Donc : le script de contenu la confie au service worker **dans la portée de
l'événement**, jamais depuis un minuteur, et le service worker — qui ne navigue pas
— ramène l'invite sur la page qui suit, à son chargement terminé
(`chrome.tabs.onUpdated`, qui n'exige aucune permission, §4). Un test lit la source
de l'écouteur de `submit` et échoue s'il y réapparaît un `setTimeout`.

### L'origine enregistrée est celle de la saisie, jamais celle de la page d'arrivée

C'est le point le plus important de cette correction, et le seul qui pourrait
faire des dégâts s'il était pris à l'envers. Une connexion sur
`accounts.exemple.fr` arrive couramment sur `app.exemple.fr` — ce n'est pas un cas
tordu, c'est le cas courant, souvent avec un fournisseur d'identité au milieu.

L'entrée est donc écrite pour l'origine **où le mot de passe a été tapé**, prise de
`sender.url` au moment de la capture — l'URL du cadre telle que le navigateur la
rapporte, jamais un champ de message, jamais l'URL de la page qui affiche l'invite.
Prendre l'autre produirait une entrée dont l'origine ne correspondra plus jamais,
donc un remplissage qui cesse silencieusement de fonctionner ; et, plus grave, cela
rattacherait un identifiant à une origine contre laquelle le propriétaire ne s'est
jamais authentifié.

Corollaire d'affichage : **l'invite nomme cette origine sur sa propre ligne**, et
dit explicitement, quand la page affichée n'est pas celle-là, où la saisie a eu
lieu et où l'on se trouve. Une invite qui demanderait « enregistrer ce mot de
passe ? » sans dire pour qui, posée sur une autre page que celle de la connexion,
invite à la méprise — et serait un cadeau fait à qui sait provoquer une
redirection.

### Ce que le service worker retient, et pour combien de temps

`extension/src/arriere-plan/propositions.js`. C'est le seul endroit de l'extension
qui retienne un mot de passe plus longtemps qu'un appel de fonction, et tout ce
fichier consiste à borner ce fait.

| Borne | Valeur | Pourquoi |
|---|---|---|
| Support | **mémoire seule** | `chrome.storage.local` écrirait ce mot de passe en clair dans le profil de l'extension, sur le disque. La permission `storage` n'est pas demandée, et un test interdit de nommer un moyen de persister (§4). |
| Nombre | **une par onglet** | Le registre est indexé par onglet : une nouvelle saisie remplace la précédente. Rien ne peut s'accumuler. |
| Durée | **90 secondes**, échéance ferme | Voir ci-dessous. |
| Effacement | à l'écriture, au refus, à la fermeture de l'onglet, à l'échéance | Un minuteur efface même si personne ne relit, et chaque lecture revérifie l'échéance. |
| Diffusion | **jamais vers une page** | L'invite reçoit une origine et un nom d'utilisateur, en réponse à sa propre réclamation, et seulement dans le cadre de premier niveau. |

**Le choix de 90 secondes.** Ce qu'il faut couvrir : la soumission, la chaîne de
redirections, le chargement de la page d'arrivée, puis le temps que le propriétaire
lise l'invite, corrige éventuellement le nom d'utilisateur, et clique. Les
premières étapes se comptent en secondes ; la dernière est humaine, et une invite
qui expire sous les yeux de celui qui la lit ne vaut pas mieux qu'une invite
absente. Ce qui l'empêche d'être plus long : ce mot de passe est en clair, et il
est retenu dans un contexte qui **survit à la page**.

La comparaison avec l'ancien tampon du script de contenu mérite d'être faite
exactement. Celui-ci était borné à deux minutes, mais sa borne réelle était bien
plus courte : il mourait avec son document, à chaque `pagehide`. La borne d'ici est
la seule qui existe, et elle doit donc être plus stricte — elle l'est. Et
l'échéance ne se repousse jamais : ni par la confirmation d'une soumission molle,
ni par une navigation, ni par l'affichage de l'invite. Une échéance qu'un événement
répété prolongerait ne serait pas une borne.

**Un service worker arrêté perd la proposition, et c'est le bon échec.** Manifest
V3 tue le service worker dès qu'il est inactif. L'invite ne revient alors pas, et
le propriétaire enregistre son mot de passe à la main dans la fenêtre SidVault, ce
qui lui coûte une minute. Aucune persistance n'a été ajoutée pour survivre à cet
arrêt, et c'est écrit noir sur blanc dans le fichier : la rendre résistante
exigerait d'écrire le mot de passe quelque part, donc sur le disque, et aucune
commodité ne vaut ce prix.

Enfin, ce qui est dit plutôt que passé sous silence : JavaScript n'offre aucun
moyen d'effacer le contenu d'une chaîne de caractères. Ce qui est borné est la
durée pendant laquelle une **référence** est tenue, jamais la présence des octets
dans le tas du processus. C'est une raison de plus pour que la durée soit courte, et
une raison de plus pour que rien ne soit écrit ailleurs.

### Un seul tampon, et deux règles qui n'ont pas changé

Le script de contenu **ne retient plus aucune valeur de champ** entre deux
événements : il relit les champs au moment de la soumission et transmet. Il n'y a
donc plus qu'un tampon dans toute l'extension, celui du service worker, décrit
ci-dessus. L'invite qu'il affiche ne porte pas le mot de passe : elle nomme une
origine, propose un nom d'utilisateur, et le clic fait écrire le service worker
depuis sa propre copie. Un mot de passe saisi ne repasse donc jamais par une page,
pas même par celle qui l'a saisi.

Les deux règles antérieures tiennent toujours, et ce sont elles qui gouvernent la
distinction. Un mot de passe **rempli** vient du coffre et n'est jamais retenu, ni
par la page ni par le service worker. Un mot de passe **saisi** n'est pas encore
dans le coffre, et l'oublier avant que son propriétaire ait pu répondre à l'invite
reviendrait à ne pas offrir la fonction.

Corollaire inchangé : pour savoir si les valeurs soumises viennent du coffre —
auquel cas il n'y a rien à proposer — l'extension consulte un **drapeau** disant si
l'utilisateur a modifié un champ depuis le remplissage, jamais une comparaison de
mots de passe. Comparer exigerait de garder le mot de passe rempli en mémoire.

Un défaut voisin a été corrigé au passage, parce qu'il aurait été aggravé sinon.
Poser une valeur dans un champ émet un événement `input` — il le faut, sans quoi un
formulaire géré par un cadriciel garde son ancienne valeur —, et le script de
contenu avait bien un drapeau pour distinguer ces événements d'une frappe. **Ce
drapeau n'était lu nulle part.** Cela se voyait sur un enchaînement précis :
remplissage, puis code à usage unique, puis soumission — les événements du second
effaçaient la trace « ce formulaire vient du coffre », et l'invite proposait
d'enregistrer le mot de passe que le coffre venait de livrer. Il est maintenant lu,
et un test échoue si la ligne disparaît.

### La soumission molle des applications monopage

Elle souffrait du même défaut, en plus discret, et il a été corrigé de la même
façon. L'heuristique reste celle du §6.5 de `docs/design.md` : après un Entrée dans
un champ ou un clic sur un bouton, on regarde sept cents millisecondes plus tard si
le champ de mot de passe a disparu. Mais une application monopage qui finit par
vraiment naviguer — après son appel réseau, par un `location.assign` — détruisait le
script de contenu avant ce contrôle, et l'invite se perdait comme dans le cas dur.

La saisie est donc confiée **d'emblée**, dans la portée de l'événement, marquée
*provisoire* : le service worker la retient sans rien présenter. Le contrôle différé
ne fait plus que trancher — le champ a disparu, on confirme ; il est toujours là, ce
n'était pas une soumission, on reprend. Et si la page s'en va avant le contrôle,
`pagehide` confirme : un champ de mot de passe qui disparaît avec son document tout
entier est la forme la plus nette du signal que ce contrôle cherche.

Ce que cela coûte, dit franchement : un mot de passe saisi atteint le service worker
sur un simple Entrée, plus souvent qu'une vraie soumission. Il y reste sept cents
millisecondes quand rien n'a été soumis, contre deux minutes dans la page avec
l'ancienne forme. Et la reprise ne touche **que** les saisies provisoires : sans
cette condition, le contrôle différé d'un clic sur le bouton de soumission
effacerait la proposition que le `submit` bien réel, arrivé entre-temps, vient de
déposer.

### La pastille sur l'icône, et ce qu'elle n'est pas

Une pastille — un chiffre, jamais un nom d'origine : cela se lit par-dessus
l'épaule — marque l'onglet où une proposition attend, et disparaît dès qu'elle a
servi ou qu'elle est refusée. Elle existe parce qu'un état retenu par le service
worker et invisible est un mauvais état : le propriétaire doit pouvoir constater
que SidVault tient encore quelque chose.

Ce n'est **qu'un signal**, et il faut le dire : la pastille ne se clique pas pour
retrouver l'invite. Ce qui ramène l'invite est le chargement de page suivant, aussi
souvent qu'il en faut dans les quatre-vingt-dix secondes — ce qui couvre la
connexion qui rebondit sur trois pages avant d'arriver, et rend l'invite manquée
rare. La rendre cliquable demanderait de porter la proposition dans la fenêtre de
l'extension, ce qui est une fonction de plus, non une correction de défaut ; c'est
au §12.

`chrome.action` n'exige aucune permission au-delà de la clé `action` du manifeste.
En revanche — **et cela n'a été trouvé qu'en pilotant** — Chrome remet à zéro
l'état par onglet de l'action à chaque changement de document : la pastille posée au
moment de la saisie était vide sur la page d'arrivée, précisément là où elle a du
sens. Elle est donc reposée à chaque chargement terminé, et le faux navigateur des
tests imite maintenant cette remise à zéro pour que la régression échoue en test
plutôt qu'à l'écran.

### Création, entrée déjà connue, et le cas qui n'est pas décidable ici

| Situation | Comportement |
|---|---|
| Identifiant inconnu pour cette origine | Proposer la **création**, écrite sur clic |
| Identifiant connu, pour cette origine | **Invite informative**, aucune écriture |
| Identifiant et mot de passe identiques à ceux du coffre | **Non décidable par l'extension** |

**Pourquoi la deuxième ligne ne dit pas « proposer la mise à jour ».** C'est ce
que `docs/design.md` §6.5 prescrit, et l'extension ne peut pas le faire sans
détruire des données. `UpdateEntry` est un remplacement complet (§3, point 2) :
l'entrée est reconstruite depuis le brouillon reçu, corps secret compris. Or
l'extension ne peut pas relire la note ni la graine TOTP de l'entrée — ce sont des
secrets, `RevealSecret` lui est refusé — et ne peut donc que les réécrire à vide.
Mettre à jour un mot de passe depuis le navigateur détruirait silencieusement la
graine TOTP de l'entrée, et l'extension ne dispose même pas d'un `has_note` qui
lui permettrait d'avertir pour la note.

Entre créer le doublon que §6.5 interdit et détruire une graine TOTP, il y a un
troisième choix : ne rien écrire, le dire, et renvoyer vers une surface qui en a
le droit. L'invite affiche alors « Entrée déjà connue », explique en une phrase
pourquoi l'extension ne touche pas à l'entrée, et n'a qu'un bouton **Fermer**.
Aucun doublon n'est créé, aucune donnée n'est perdue, et l'utilisateur sait quoi
faire. Ce qu'il faudrait pour faire mieux — un message de mise à jour du seul mot
de passe, ou une sémantique de mise à jour partielle — est demandé au §12.

Le troisième cas est le « silence total » de §6.5. Le décider exige de comparer le
mot de passe saisi à celui du coffre, donc de lire celui du coffre, donc
`RevealSecret`. C'est donc l'agent, seul détenteur des deux valeurs, qui devra
reconnaître une mise à jour sans effet. Aujourd'hui la question ne se pose pas :
l'extension n'écrit jamais sur une entrée existante.

**Ce silence n'est pas implémenté, et c'est un choix de sécurité, pas un
oubli.** Trois façons de l'obtenir ont été examinées et écartées :

- **Lire le mot de passe par `FillCredential` et comparer dans le service
  worker** (essayé, puis écarté). Le résultat se voit depuis la page : l'hôte de
  l'invite vit dans `document.body`, et sa présence dit « mot de passe
  différent », son absence « mot de passe juste ». Un script hostile sur la
  même origine (une XSS) soumet un formulaire avec l'identifiant de
  l'utilisateur et une supposition, puis regarde : l'extension devient un
  oracle sur le mot de passe enregistré, sans aucun geste de l'utilisateur. Le
  mot de passe serait en outre servi sans clic (§6.3), et le journal de
  l'agent noterait « servi » pour des remplissages qui n'ont pas eu lieu ;
- **Comparer dans l'agent** par une requête dédiée. Elle déplacerait l'oracle
  sans le fermer : tout client de classe `Browser` pourrait interroger « ce mot
  de passe est-il le bon ? », et la page verrait toujours la différence si le
  verdict pilote l'invite ;
- **Se taire pour toute entrée connue**, quel que soit le mot de passe. La page
  verrait alors une invite pour un identifiant inconnu et rien pour un
  identifiant connu : un oracle sur les comptes présents dans le coffre.

Le comportement retenu affiche la même invite informative que le mot de passe
saisi soit identique ou non : ce que la page observe ne dépend jamais du
coffre. Le seul coût est une invite superflue quand l'utilisateur retape à la
main un mot de passe déjà enregistré ; un remplissage par SidVault, lui, n'en
produit pas. Une version acceptable devra garder le verdict **hors de la
page** (pastille de l'icône, fenêtre de l'extension) et le faire rendre par
l'agent avec un journal et une limite d'essais qui lui soient propres.

La décision création / entrée connue est **reprise au moment de l'écriture**, sur
les entrées telles qu'elles sont alors. S'en tenir à la décision calculée au
moment de l'invite laisserait une fenêtre pendant laquelle un enregistrement fait
ailleurs produirait un doublon.

### Ce que l'invite ne couvre pas

Une soumission faite dans un cadre qui ne partage pas l'origine du document de
premier niveau ne donne pas d'invite. La raison est mécanique : au moment d'une
soumission il n'y a aucun geste utilisateur, donc pas d'`activeTab`, donc le
service worker ne peut pas interroger le cadre principal pour comparer les
origines. Refuser est la direction sûre, et c'est dit ici plutôt que découvert. La
garde est dans le script de contenu, avant l'envoi : un cadre qui ne partage pas
l'origine du sommet ne confie rien.

Une page d'arrivée où le script de contenu n'existe pas — une page `http`, une page
interne du navigateur — n'affiche pas l'invite. La proposition n'est pas perdue pour
autant : elle reparaîtra au prochain chargement d'une page https dans cet onglet, si
son échéance n'est pas passée.

Et si le service worker a été arrêté entre la connexion et la page d'arrivée,
l'invite ne revient pas du tout. C'est délibéré, et c'est dit plus haut.

---

## 10. Détection des champs

Par fiabilité décroissante, comme le prescrit `docs/design.md` §6.4 : l'attribut
`autocomplete` normalisé, puis le type d'`input`, puis des motifs sur
`name`/`id`/`placeholder`/étiquette/`title`, puis — en dernier recours et
seulement ancré par un mot de passe déjà reconnu — le champ de saisie libre qui
précède ce mot de passe dans le même formulaire.

Ce que le détecteur refuse toujours : un champ invisible, désactivé ou en lecture
seule. C'est aussi la défense contre le formulaire invisible qu'une page pose pour
se faire remplir en douce (`docs/design.md` §6.3) : même sur geste utilisateur, on
ne remplit pas ce que l'utilisateur ne voit pas.

Les champs sont regroupés par formulaire avant d'être appariés : sur une page
portant à la fois une connexion et une inscription — cas très courant — remplir
le nom d'utilisateur de l'une et le mot de passe de l'autre produirait deux
champs remplis et aucune connexion.

Cinq formes sont distinguées : `connexion`, `nouveau-mot-de-passe` (inscription
ou changement), `deux-etapes` (identifiant seul), `mot-de-passe-seul` (seconde
étape), `aucun`. Sur un changement de mot de passe, c'est **l'actuel** qui est
rempli depuis le coffre, pas le nouveau.

**Cette partie ne sera jamais terminée**, et `docs/design.md` §6.4 le dit déjà.
Le relevé des formulaires réels versionné dans
`extension/tests/donnees/formulaires-reels.json` est là pour que chaque site
ajouté au corpus reste couvert.

### L'icône dans le champ

L'icône que prévoit `docs/design.md` §6.3 existe désormais : un petit cadenas
ancré au champ d'un formulaire de connexion reconnu, qui ouvre au clic un
panneau listant les comptes du site et remplit sur choix — sans passer par la
fenêtre de l'extension.

**Elle n'apparaît pas partout.** Le champ d'ancrage est choisi par
`trouverChampAncre` à partir du relevé de cette même section : il faut un cadre
qui partage l'origine du document de premier niveau, il faut une forme de
**connexion** (`connexion`, `deux-etapes`, `mot-de-passe-seul`) — une
inscription ou un changement de mot de passe n'en obtient pas — et l'icône se
pose sur le mot de passe s'il y en a un, sinon sur l'identifiant. Elle naît
au chargement, puis, en filet, au premier `focusin` pour les formulaires
qu'un cadriciel monte après coup. Elle suit ensuite son champ image par image,
et **change de champ** quand le sien est caché ou retiré et qu'un autre champ
de connexion visible a pris sa place : c'est le passage de l'identifiant au
mot de passe sur les connexions en deux étapes qui ne rechargent pas la page
(Google, Microsoft).

**Connexion en deux étapes.** Le compte rempli à l'étape de l'identifiant est
retenu par le service worker (son identifiant d'entrée seulement, en mémoire,
pour le même onglet et la même origine exactement, cinq minutes au plus), et
mis en tête du panneau à l'étape du mot de passe, avec la mention « Choisi à
l'étape précédente ». Il ne remplit rien de lui-même : un clic reste exigé. Il
est oublié dès que l'étape du mot de passe est remplie. Une connexion dont les
deux étapes sont sur deux origines différentes n'en profite pas, et c'est
voulu : un choix fait sur un site ne trie pas la liste d'un autre. C'est la
réserve du paragraphe précédent tenue par construction — un élément visible sur
les pages qui ont un formulaire de connexion, pas sur toutes les pages https.

Son hôte vit dans `document.body`, en racine fantôme **fermée** et
`all: initial`, comme l'invite d'enregistrement du §9, et se marque
`data-sidvault-role="remplissage-rapide"` : les deux hôtes vivent au même
endroit, et il faut pouvoir les distinguer sans ouvrir des racines qui sont
fermées. Le cadenas est dessiné nœud par nœud (`createElementNS`), jamais par
`innerHTML`, pour la même raison qu'au §4 : la politique de sécurité de contenu
de la page ne doit rien avoir à autoriser pour nous.

**Le panneau n'ajoute aucun mécanisme de remplissage.** Il parle au service
worker par trois sujets — `candidatsRemplissageRapide`, `deverrouillerDepuisPage`,
`remplirDepuisPage` — et ces trois-là ne font qu'offrir un second déclencheur à
ce qui existait déjà :

- **les candidats** sont l'état du coffre et la liste déjà filtrée du §8, réduite
  à `id`/`title`/`username`. Aucun mot de passe n'y figure, et le panneau n'en
  reçoit donc jamais un ;
- **le déverrouillage** est le message que le popup envoie déjà. L'agent ne
  répond qu'une fois sa fenêtre native refermée (`docs/design.md` §7.1), donc le
  panneau relit les candidats à la réponse, sans sondage ;
- **le remplissage** appelle `autoriserPuisRemplir`, la fonction que le popup
  utilise déjà : diffusion à tous les cadres de l'onglet, réclamation par le seul
  cadre capable et autorisé, secret servi en réponse à cette réclamation (§6). Le
  chemin du secret ne change pas d'un octet.

Le `tabId` et l'origine viennent d'`expediteur`, jamais du message — la page qui
clique ne dit pas qui elle est, et ne serait pas crue si elle le disait
(`docs/design.md` §6.2 point 3).

### Pourquoi ces trois sujets exigent le cadre principal

Venir du navigateur ne suffisait pas : encore faut-il savoir **de quel cadre**.
Écrit sans cette exigence, le remplissage rapide prenait l'origine du *cadre*
et l'annonçait à l'agent comme origine de premier niveau. Dans une iframe
d'origine tierce, `FillCredential` partait donc avec `origin` et `top_origin`
égales — et le refus `ThirdPartyFrame` que le §6 déclare appliqué trois fois ne
se déclenchait jamais, faute d'une différence à constater. Les deux autres
sujets ouvraient la même porte plus discrètement : lister les entrées d'une
origine, et **faire surgir la fenêtre native de mot de passe maître**, depuis
un cadre que le propriétaire du coffre n'a pas visé.

Le routage refuse donc les trois sujets dès que `expediteur.frameId` n'est pas
`0`, du même refus nu qu'un sujet inconnu — un cadre imbriqué n'a pas à
apprendre qu'il existe une fonction dont il est exclu. La garde de page
(`trouverChampAncre`) ne remplace pas celle-ci et ne la précède que par
courtoisie : elle vit dans la page, donc dans ce qu'un attaquant contrôle,
tandis que `frameId` vient du navigateur.

Cela posé, une page de premier niveau peut émettre ces trois messages, et
n'obtient rien qu'elle n'aurait pu obtenir en simulant un clic sur la fenêtre de
l'extension : la liste de ses propres entrées, une fenêtre de déverrouillage qui
demande le mot de passe maître à l'utilisateur, et un remplissage dont le secret
ne lui est pas rendu.

L'icône suit son champ au défilement et au redimensionnement, se cache quand le
champ quitte la fenêtre, et disparaît avec lui. Le panneau, lui, se ferme dès
que la page bouge sous lui — sauf quand c'est son propre contenu qui défile,
distinction que `surDefilement` fait sur le chemin composé de l'événement.

---

### La fenêtre de l'extension

La fenêtre qui s'ouvre au clic sur l'icône (`src/fenetre/`) a deux onglets.

**Comptes** liste les entrées du site de l'onglet, chacune avec un avatar à
l'initiale sur une teinte stable par titre (le panneau injecté dans les pages
emploie la même règle). Un champ de recherche apparaît à partir de trois
comptes et filtre sur le titre, l'identifiant et les adresses. Une entrée
porteuse d'un TOTP a un bouton **Code** qui affiche le code à usage unique avec
un anneau de compte à rebours, le renouvelle à son échéance, et propose de le
copier ou de le poser dans le champ de la page.

Ce code est **la seule valeur venue du coffre qui atteigne la fenêtre**. Il y
arrive par le sujet `lireCodeTotp` du service worker, accepté de la fenêtre
seulement, et l'agent lui applique le verdict d'origine de `TotpCode` avec
l'origine de l'onglet lue dans `chrome.tabs` : une entrée d'un autre site est
refusée. C'est un code, jamais la graine, et il expire en trente secondes. Le
mot de passe d'une entrée, lui, n'atteint toujours pas la fenêtre.

**Générateur** tire un mot de passe localement, par le même
`generateur-mdp.js` que la suggestion dans les pages (`crypto.getRandomValues`),
avec la longueur, les types de caractères, l'exclusion des caractères ambigus
et une estimation de l'entropie. Rien n'est envoyé à l'agent ni enregistré : le
bouton Copier passe par `navigator.clipboard`, sur clic, sans permission
supplémentaire.

## 11. Tests

```bash
cd extension
node --test "tests/*.test.js"
```

Aucune installation, aucune dépendance, aucun réseau : `node --test` suffit.
`extension/package.json` ne déclare ni `dependencies` ni `devDependencies`, et un
test échoue si cela change ou si un `node_modules` apparaît. Le fichier existe
pour une seule raison : dire à Node que ces fichiers sont des modules ES. Les
navigateurs l'ignorent.

Ce qui est couvert :

- **origine et correspondance** — schémas refusés, http refusé, ports, casse,
  point final, homographes punycode, `exemple.fr.malveillant.net`, sous-domaines,
  rétrogradation de schéma, identifiants portés par l'URL, adresse absente contre
  adresse illisible ;
- **accord avec `sidvault_agent::origin`** — les vecteurs adverses de son propre
  tableau rejoués depuis l'extension, dans les deux sens : aucune origine hostile
  proposée, aucune forme légitime écartée, mêmes URLs stockées acceptées et
  refusées, littéraux IP compris, et la forme de ce qui est envoyé (une origine
  nue, sans chemin, sans requête, sans identifiant d'utilisateur) ;
- **candidats** — les deux paniers, la relation de voisinage et ce qu'elle refuse,
  l'ordre stable, les entrées mal formées ;
- **détection de champs** — chaque règle, chaque piège connu, plus un relevé de
  six pages de connexion réelles capturé dans un navigateur ;
- **proposition d'enregistrement** — déclenchement, création contre entrée déjà
  connue, homonymes, normalisation des identifiants, et le cas non décidable du
  §9 ;
- **la proposition qui survit à la navigation** (`tests/proposition.test.js`), jouée
  de bout en bout dans le faux navigateur : la page de connexion est **détruite**
  aussitôt après la soumission — un cadre détruit ne reçoit plus rien, n'envoie plus
  rien, et la réponse à un message déjà parti ne lui parvient jamais —, puis l'invite
  paraît sur la page d'arrivée. Sont couverts : l'origine enregistrée, qui est celle
  de la saisie et non celle de l'arrivée ; **le mot de passe écrit, vérifié en le
  faisant ressortir du faux coffre par un remplissage** ; l'invite qui reparaît après
  plusieurs rebonds ; la page sans script de contenu qui ne perd pas la proposition ;
  la racine fantôme fermée ; l'absence de toute écriture avant le clic ; le refus qui
  efface ; l'entrée déjà connue qui n'offre que « Fermer » ; le silence sur un
  formulaire que SidVault vient de remplir ; la pastille posée, **reposée après la
  navigation** et retirée ; l'effacement à la fermeture de l'onglet ; une proposition
  par onglet et pas deux ; un onglet qui ne voit pas celle d'un autre ; la soumission
  molle dans ses trois issues — champ disparu, page partie, rien de soumis ; et
  l'échéance, éprouvée sur le registre lui-même avec une horloge injectée, comme les
  dix secondes d'une autorisation de remplissage ;
- **transport** — l'échec honnête quand le relais manque, le muet, l'interrompu,
  la corrélation, les événements, la forme de réponse que l'agent emploie
  réellement, le refus d'origine indistinguable, et **la preuve que
  `UpdateEntry` détruit la graine TOTP d'une entrée** — ce test existe pour
  documenter le danger du §9, pas une fonction ;
- **manifeste** — permissions exactes, absence d'`host_permissions` et
  d'`<all_urls>`, politique de sécurité, absence de toute ressource distante,
  absence de tout `console.*`, absence de dépendance ;
- **autorisations de remplissage** — chaque façon de réclamer ce qu'on n'a pas le
  droit de réclamer, et son refus : jeton inventé, seconde réclamation, jeton
  périmé à la milliseconde, autre onglet, autre origine, autre entrée, autre
  genre, jeton d'un remplissage déjà terminé. Le premier test du fichier établit
  qu'une réclamation **légitime** passe, sans quoi les refus qui suivent ne
  prouveraient rien ;
- **le remplissage joué en entier** — fenêtre, service worker, cadres et faux
  agent, dans un faux navigateur qui imite le routage de messages de Chrome, y
  compris sa règle décisive : une réponse ne va qu'à l'expéditeur, un envoi sans
  `frameId` va à tous les cadres. Sont couverts le cadre principal, **le
  sous-cadre de même origine**, le cadre d'origine tierce qui ne reçoit rien et
  n'obtient rien même en présentant le vrai jeton, la page sans champ qui
  n'interroge pas le coffre, et le code TOTP. À chaque test, tout ce qui est passé
  à `chrome.tabs.sendMessage` est fouillé à la recherche du mot de passe de
  démonstration ;
- **les deux origines de `TotpCode`, prouvées par le comportement et non par la
  lecture du code.** Le faux agent vérifie l'origine d'une demande de code
  **avant** de regarder si l'entrée porte un générateur, exactement comme l'agent :
  les deux issues se distinguent donc, et une entrée sans générateur sur la bonne
  origine répond « introuvable » là où une demande sans origine répondrait
  « refusé ». Un service worker qui aurait oublié de déclarer ses origines — ce
  qu'il faisait avant ce jalon — échoue sur ce test. Le pendant est là aussi : une
  entrée à générateur enregistrée sur une autre origine ne rend aucun code ;
- **la garde structurelle** — le constructeur de messages vers la page refuse tout
  sujet hors liste, laisse tomber tout champ hors gabarit (un mot de passe glissé
  dans l'appel n'arrive nulle part), contraint la forme de chaque valeur, et ne
  recopie jamais dans son refus la valeur refusée. Deux tests lisent la **source**
  de `service.js` et exigent que `chrome.tabs.sendMessage` n'y soit nommé qu'à un
  endroit, dans la fonction qui construit d'abord le message ; un troisième
  compare les littéraux recopiés dans le script de contenu aux constantes de
  `protocole.js`.

Le script de contenu est chargé par les tests **tel quel**, comme le script
classique qu'il est, plutôt que par une copie compilée : ce qui est testé est ce
que le navigateur exécute. Le service worker aussi — les tests de remplissage
importent `src/arriere-plan/service.js` et lui donnent un faux `chrome`.

### Ce que les tests ne prouvent pas

Une suite verte ne prouve pas qu'un script de contenu remplit un formulaire. La
moitié DOM du détecteur, la pose des valeurs, l'invite d'enregistrement et
l'affichage de la fenêtre ne se vérifient que dans un navigateur. Ils y ont été
vérifiés ; le rapport de ce jalon dit lesquels, dans quel navigateur, et ce qui
n'a pas pu l'être.

Le faux navigateur des tests de remplissage réduit le DOM à ce que le détecteur
lit d'un champ : pas de mise en page, pas de cascade, pas de véritable
encapsulation de racine fantôme, et `HTMLInputElement.prototype` sans mutateur
`value` — la pose y passe donc par l'affectation de repli, et non par le mutateur
natif qu'un vrai navigateur emploie. Ce qu'il prouve est le **protocole** : qui
reçoit quoi, qui est refusé, et ce qui ne circule pas. Le renversement du §6 a par
ailleurs été exercé dans un vrai Edge, et le tableau du §6 dit exactement ce qui y
a été observé.

Ses nœuds de rendu retiennent leur texte et leurs écouteurs, ce qui suffit à lire et
à cliquer l'invite — mais un test y voit à travers la racine fantôme, ce qu'un vrai
navigateur interdit. L'encapsulation, elle, ne se vérifie donc que dans un
navigateur, et elle y a été vérifiée : voir le tableau ci-dessous.

### Le retour de l'invite après une navigation, dans un vrai navigateur

Piloté dans **Edge 151** (`Edg/151.0.4129.86`) par CDP, extension chargée non
empaquetée dans un **profil jetable** — jamais celui du propriétaire, ce qui a été
recontrôlé sur la ligne de commande des processus vivants —, transport de
démonstration, **sans agent SidVault de test** : le chemin de l'enregistrement n'en
a pas besoin. Deux origines https locales, `https://127.0.0.1:8443` portant le
formulaire de connexion et `https://127.0.0.1:8444` où une redirection 302 dépose
l'utilisateur après la soumission — deux origines différentes, comme
`accounts.exemple.fr` et `app.exemple.fr`. Vrais clics de souris, vraie frappe,
vraie navigation. `chrome.tabs.sendMessage` a été enveloppé dans le service worker
pour journaliser tout ce qui part vers une page.

| Ce qui a été fait | Ce qui a été observé |
|---|---|
| Connexion sur 8443, redirection vers 8444 | L'invite paraît **sur 8444**, avec `https://127.0.0.1:8443` sur sa propre ligne et la phrase « Ce mot de passe a été saisi sur https://127.0.0.1:8443 ; cette page-ci est https://127.0.0.1:8444 ». Le nom d'utilisateur saisi y est prérempli. |
| Ce que la page peut voir de l'invite | Son élément hôte, et rien de plus : `hote.shadowRoot` vaut `null`, son `textContent` est vide, et le mot de passe n'apparaît pas dans le DOM. La racine fermée tient. |
| Ce qui est parti vers une page | Trois messages `propositionEnAttente`, tous avec `{ frameId: 0 }`, chacun ne portant que `{ sujet }`. Aucun mot de passe dans le journal complet de la séance. Console du service worker vide. |
| `chrome.tabs.onUpdated` avec `["nativeMessaging", "activeTab"]` pour tout manifeste | S'abonne et se déclenche. L'objet reçu ne porte que `{ status }` — aucune URL, aucun titre. |
| Avant tout clic | Aucune entrée créée, ni pour 8443 ni pour 8444. |
| Clic réel sur « Enregistrer », dans la racine fermée | « Enregistré. » L'entrée existe **pour 8443**, avec le bon nom d'utilisateur ; **aucune pour 8444**. |
| Retour sur 8443, remplissage de l'entrée créée | Les champs reçoivent exactement le nom et le mot de passe tapés. C'est le contrôle qui ne se triche pas : le bon mot de passe a été écrit sous la bonne origine. |
| Pastille | `"1"` sur la page d'arrivée, `""` après l'enregistrement. |
| Clic réel sur « Pas maintenant » | Pastille vidée, aucune entrée créée, et un rechargement de la page ne fait pas revenir l'invite. |

**Un défaut a été trouvé là et nulle part ailleurs** : Chrome remet à zéro l'état
par onglet de l'action à chaque changement de document, de sorte que la pastille
posée au moment de la saisie était vide sur la page d'arrivée. Elle est désormais
reposée au chargement terminé, et le faux navigateur imite cette remise à zéro.

Ce qui n'a **pas** été exercé dans un navigateur, de ce jalon : l'arrêt du service
worker entre la connexion et la page d'arrivée. Un débogueur attaché empêche
justement Manifest V3 de l'arrêter. Le comportement attendu est de perdre l'invite,
c'est écrit dans le code comme un choix, et rien n'a été ajouté qui pourrait la
faire revenir.

Ce qui n'a **pas** été exercé dans un navigateur : le chemin du **code TOTP**.
Le faux agent n'accorde un code qu'à une entrée qui porte une graine, et les
entrées créées pendant le pilotage — par l'invite d'enregistrement, seule voie
d'écriture depuis le navigateur — n'en portent jamais. Le chemin est couvert par
les tests, dans le faux navigateur, et il est le même code que celui du mot de
passe à un appel près.

---

## 12. Ce qui reste à faire

Rien de cette liste n'est écrivable depuis l'extension : chaque ligne demande une
addition au protocole ou un composant qui n'existe pas.

- ~~**`sidvault-proxy`**~~ — livré (`crates/sidvault-proxy`, §13). Ce qui reste
  de son côté : **les textes français de ses cinq nouveaux codes d'échec** dans
  la table `TEXTES_ECHEC` de `extension/src/commun/protocole.js` (§13), sans
  lesquels l'utilisateur lit une phrase générique là où la cause est connue.
- **Un moyen de changer un mot de passe sans détruire le reste de l'entrée** :
  soit un message de mise à jour du seul mot de passe, soit une sémantique de
  mise à jour partielle sur `EntryDraft`, soit un champ `has_note` sur
  `EntrySummary` qui permettrait au moins d'avertir. Sans cela, §9 restera
  informatif et `docs/design.md` §6.5 restera à moitié livré.
- ~~**Un champ `origin` sur `ListEntries`**, pour que le filtrage ait lieu côté
  agent plutôt que sous les yeux de la classe `Browser`, qui reçoit aujourd'hui
  l'inventaire complet des métadonnées du coffre (§3).~~ **Fait** : `ListArgs`
  porte `origin` (`crates/sidvault-proto/src/message.rs`), et
  `sidvault_agent::actor::handle_list_entries` filtre désormais lui-même —
  exact ou voisin (`sidvault_agent::origin::est_voisine`, le port agent
  d'`estVoisine`), étiqueté sur `EntrySummary::origin_match` — avant que la
  classe `Browser` ne voie quoi que ce soit. `extension/src/arriere-plan/service.js`
  déclare cette origine à chaque appel (`argsListe`), et
  `extension/src/arriere-plan/transport-factice.js` imite le même filtrage
  pour que le transport de démonstration reste fidèle à l'agent réel. Le tri
  côté extension (`classerEntrees`) n'a pas été retiré : il continue de
  fonctionner à partir des URLs brutes, ce qui reste correct que l'agent ait
  déjà filtré ou non, et sert toujours de repli pour `transport-factice.js`.
- ~~**De quoi appliquer `docs/design.md` §6.2 point 4 côté agent.**~~ **Fait** :
  `FillArgs` porte `top_origin` en plus de `origin`, et l'agent refuse dès que
  les deux diffèrent. La décision est passée du côté qui a autorité.
- **`OpenDesktopWindow`**, ou le motif généralisé que `docs/j2b-spec.md` §16
  point 8 envisage.
- ~~**L'amendement de `docs/design.md` §6.2 point 1**~~ — **fait** : le document
  liant prescrit l'égalité exacte de l'hôte, comme l'agent et l'extension
  l'appliquaient déjà (§8).
- ~~**Une origine sur `TotpCode`, pour la classe `Browser`.**~~ **Fait** :
  `TotpArgs` porte `origin` et `top_origin`, comme `FillArgs`, et l'agent applique
  à un client `Browser` le même verdict d'origine qu'au mot de passe
  (`docs/design.md` §6.2 point 6). Le message reste ouvert aux trois classes — le
  resserrer n'aurait pas protégé le code, cela aurait supprimé le remplissage du
  second facteur — mais un `Browser` qui ne déclare aucune origine est désormais
  refusé, et les deux classes sans page (`Terminal`, `Renderer`) sont refusées si
  elles en déclarent une. La garde de l'extension **reste en place** et n'est pas
  devenue redondante : elle contraint les cadres d'une page, elle évite d'émettre
  une demande qui serait refusée, et le service worker remplit maintenant les deux
  champs depuis le navigateur — `top_origin` de l'URL de l'onglet, `origin` de
  `sender`, exactement comme pour un remplissage (§6).
- **L'exception https par entrée** que `docs/design.md` §6.2 point 2 autorise :
  aucune n'est implémentée, et une page http est refusée sans recours.
- ~~**L'icône dans le champ** du §10, si l'usage la réclame.~~ **Fait** : ancrée
  aux seuls formulaires de connexion, elle ouvre un panneau qui emprunte les
  chemins existants — liste filtrée du §8, fenêtre de déverrouillage de l'agent,
  `autoriserPuisRemplir` du §6 — sans en ajouter un nouveau (§10).
- **La proposition en attente, offerte dans la fenêtre de l'extension.** La pastille
  du §9 signale qu'une proposition attend, mais ne se clique pas pour la retrouver :
  seul le chargement de page suivant ramène l'invite. Porter la proposition dans la
  fenêtre en ferait un chemin de rattrapage complet, et un geste plus canonique
  encore que l'invite au regard de `docs/design.md` §6.3. C'est une fonction de plus,
  pas la correction d'un défaut, d'où sa place ici.
- **Le portage Firefox**, cible secondaire de `docs/design.md` §10.

---

## 13. Installer et déclarer le relais

`sidvault-proxy` existe (`crates/sidvault-proxy`). Pour l'installer et le
déclarer, il y a désormais deux chemins, et ce qui suit décrit le second —
celui des développeurs. Le premier, pour qui est arrivé par l'installeur
`.exe`, est déjà complet au §2 : charger l'extension depuis
`%ProgramFiles%\SidVault\extension`, puis **SidVault → Paramètres →
« Déclarer l'extension… »**, qui demande une élévation parce que le
manifeste qu'elle modifie vit sous `%ProgramFiles%`. C'est la voie prévue
pour toute installation posée par l'installeur, et `sidvault
declarer-extension <identifiant>` depuis un terminal administrateur en est
l'équivalent en ligne de commande — la même sous-commande que le bouton
appelle.

Ce qui suit — `install.ps1 -ExtensionId` — reste le chemin d'une installation
depuis les sources, et l'ordre des étapes compte.

```powershell
# 1. Charger l'extension non empaquetée (§2), puis relever l'identifiant que
#    votre navigateur lui a attribué — 32 lettres, dans chrome://extensions
#    ou edge://extensions.
# 2. Installer, en le lui donnant :
.\scripts\install.ps1 -ExtensionId <identifiant>
# 3. Rouvrir le navigateur : il ne relit sa liste d'hôtes natifs qu'au
#    démarrage.
```

`-WhatIf` montre tout ce que le script ferait, sans rien écrire.

### Ce que l'installation écrit, et où

Ce qui suit décrit `install.ps1`. L'installeur `.exe` pose les mêmes
fichiers sous `%ProgramFiles%\SidVault`, mais aux clés **machine**
(`HKEY_LOCAL_MACHINE`) plutôt qu'utilisateur, pour la raison donnée en §4.3
de `docs/conception/specs/2026-09-01-installeur-exe-design.md` : un
installeur élevé qui écrirait `HKCU` écrirait la ruche de l'administrateur
dont les identifiants ont servi à l'invite UAC, pas celle de l'utilisateur
qui installe.

| Écriture | Emplacement |
|---|---|
| `sidvault-proxy.exe` | dans le préfixe, **à côté de l'agent** |
| `ch.sidvault.proxy.json` | dans le préfixe, à côté du relais |
| Clé de l'hôte natif | `HKCU\Software\Google\Chrome\NativeMessagingHosts\ch.sidvault.proxy` |
| Clé de l'hôte natif | `HKCU\Software\Microsoft\Edge\NativeMessagingHosts\ch.sidvault.proxy` |

**Portée utilisateur, jamais machine** : rien dans `HKEY_LOCAL_MACHINE`, aucun
droit administrateur. `uninstall.ps1` retire les deux clés — et seulement la
clé `ch.sidvault.proxy`, jamais son parent, où d'autres applications déclarent
leurs propres hôtes — puis efface le préfixe, manifeste compris. Il ne touche
jamais au coffre.

**Le relais doit être à côté de l'agent**, et ce n'est pas une convention de
rangement : l'agent n'accorde la classe `Browser` — la seule à qui
`FillCredential` soit ouvert — qu'aux binaires situés sous sa propre racine de
confiance (`docs/design.md` §5.2 point 2). Un relais installé ailleurs se fait
fermer la connexion sans réponse.

### La liste d'autorisation est lue deux fois, par deux personnes différentes

`allowed_origins` est la moitié appliquée par le **navigateur** : Chrome et Edge
refusent de lancer le relais pour une extension qui n'y figure pas.

Le relais **relit la même liste pour son propre compte**, dans le fichier voisin
de son exécutable. Ce n'est pas une redondance décorative. N'importe quel
processus de votre session peut lancer `sidvault-proxy.exe` et lui parler sur son
entrée standard, et ce binaire-là est précisément celui à qui l'agent ouvre
`FillCredential` : sans seconde vérification, il serait le moyen, pour un
programme local sans aucun privilège, de faire relayer des demandes de
remplissage par un binaire de confiance. La liste ne peut donc venir **ni d'un
argument, ni d'une variable d'environnement** — les deux sont sous le contrôle de
qui lance le processus.

Conséquences pratiques, toutes du même côté :

- l'identifiant change si vous supprimez puis rechargez l'extension (§2) : il
  faut relancer `install.ps1 -ExtensionId <nouvel identifiant>` ;
- sans `-ExtensionId`, le manifeste est écrit avec une liste **vide** : rien
  n'est relayé, et le script le dit plutôt que d'ouvrir par défaut ;
- un `*` dans la liste ne l'élargit pas, il l'annule : le relais rejette la
  liste entière s'il y trouve un joker.

### Ce que le relais répond quand quelque chose manque

Les codes d'échec du pont (§3) que le relais peut rendre, en plus des `ErrorKind`
de l'agent. Les cinq derniers **n'ont pas encore de texte français** dans
`extension/src/commun/protocole.js`, qui les rend par sa phrase générique ; les
ajouter à sa table est la seule chose qui manque pour que l'utilisateur lise la
cause exacte.

| Code | Quand |
|---|---|
| `message-inconnu` | message hors des sept relayables — `RevealSecret`, `OpenDesktopWindow`… |
| `reponse-illisible` | l'agent a répondu une variante que le pont ne sait pas exprimer |
| `MalformedFrame` | les `args` ne correspondent pas au message annoncé |
| `appelant-refuse` | origine appelante absente, ou hors de la liste d'autorisation |
| `agent-absent` | aucun agent n'écoute sur le pipe, ou il ne répond plus |
| `agent-refuse` | un agent écoute et ferme sans répondre : relais installé ailleurs qu'à côté de lui |
| `pont-incompatible` | l'extension annonce une version de pont que le relais ne parle pas |
| `reponse-trop-grande` | la réponse dépasse le mégaoctet du native messaging |

`agent-absent` existe parce que `relais-absent` dirait le contraire de la
vérité : le relais est installé, il répond, c'est l'agent qui manque. Afficher
« installez le relais » à quelqu'un qui vient de l'installer est le genre de
message qui fait perdre une heure.

### Ce que le relais journalise

Rien sur la sortie standard, qui est le canal du protocole ; aucun fichier
journal, qui serait la seule mémoire qu'un relais ne doit pas avoir ; et sur la
sortie d'erreur — que le navigateur capture — **uniquement des phrases
constantes**, prises dans une liste close. Aucune valeur venue du navigateur, du
pipe ou d'un message ne peut y entrer : ni une origine, ni un identifiant
d'entrée, ni un chemin. Le diagnostic ne nomme donc pas l'origine refusée ; vous
la retrouvez dans votre manifeste, qui est l'endroit où vous l'avez écrite.

### Ce qui a été vérifié, et ce qui ne l'a pas été

Vérifié contre un **agent réel** — coffre créé sur disque, agent résident,
déverrouillage par un client de classe `Terminal`, puis plus rien que le JSON du
pont : état du coffre, liste des entrées, remplissage servi sur l'origine exacte,
remplissage refusé dans un cadre d'origine tierce, refusé sans origine de premier
niveau, refusé sur une autre origine, création d'entrée puis remplissage de
celle-ci, verrouillage poussé par l'agent et reçu sans avoir été demandé,
`RevealSecret` non relayé, appelant hors liste refusé, agent absent nommé comme
tel, empreinte refusée par l'agent nommée comme telle, préfixe de longueur
absurde refusé sans allocation.

Et, depuis que `TotpCode` porte ses origines : **code servi** sur l'origine
exacte, avec son délai d'expiration et sans qu'aucune graine ne traverse le pont ;
**refusé** dans un cadre d'origine tierce, sans origine de premier niveau, et —
le cas qui compte — **sans aucune origine**, c'est-à-dire sous la forme exacte que
toute requête prenait avant ce jalon. L'entrée à générateur qui rend ce parcours
possible est créée par le CLI, jamais depuis le navigateur : une classe `Browser`
n'envoie pas de graine, donc une entrée créée par l'extension n'en porte aucune et
n'aurait jamais pu répondre autre chose que « introuvable ».

**Non vérifié : le chemin complet depuis un vrai navigateur.** Ces essais
écrivent les trames de native messaging directement sur l'entrée standard du
relais, ce qui est ce que fait Chrome, mais ce n'est pas Chrome qui les a
écrites. Restent donc à confirmer dans un navigateur : que `connectNative`
trouve bien l'hôte déclaré, que le navigateur passe l'origine sous la forme
attendue, et qu'il lance le relais avec les droits attendus. Rien de tout cela
n'est douteux ; rien de tout cela n'est prouvé ici.
