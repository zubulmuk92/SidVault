# Apparence de l'extension : une source de jetons, et des états qui existent

Jalon d'apparence, avant la 1.0. Périmètre décidé en amont : **l'apparence
seule**, aucun changement de comportement. Deux surfaces visées — la fenêtre de
l'extension et le panneau de remplissage rapide — mais l'exploration en a
trouvé quatre, et un défaut structurel qui empêchait la seconde d'être belle.

## Ce qui existait

Les mêmes valeurs de couleur vivaient à **trois** endroits, recopiées à la
main : `crates/sidvault-ui/ui/app.css`, `extension/src/fenetre/popup.css`, et
un objet littéral au milieu de `contenu.js`. `popup.css` énonçait l'intention —
« deux apparences pour un même gestionnaire de mots de passe seraient un défaut,
pas une variation » — mais rien ne la tenait.

Les surfaces injectées dans la page sont **quatre**, pas une : l'icône dans le
champ, le panneau de remplissage rapide, l'invite « mot de passe fort suggéré »
et l'invite d'enregistrement. Toutes stylées propriété par propriété via
`element.style`, choix délibéré et bien justifié — la politique de sécurité de
contenu de la page ne peut pas faire disparaître du CSSOM. Conséquence non
voulue : **aucun sélecteur**. Le survol était simulé à la main par des écouteurs
`mouseenter`/`mouseleave`, il n'existait ni `:focus-visible` ni transition, et
le thème sombre était une branche lue une seule fois à la construction.

## Ce qui a été fait

`extension/src/contenu/theme-sidvault.js` — nouveau script de contenu classique,
chargé avant `contenu.js`. Il porte les jetons sous leurs noms canoniques, la
pile de polices, et une feuille **construite** (`new CSSStyleSheet` +
`adoptedStyleSheets`) adoptée dans chacune des quatre racines fantômes.

`extension/tests/jetons.test.js` — le test qui tient les trois copies d'accord.
Pas de générateur ni d'étape de construction : l'extension n'en a délibérément
aucune. Même procédé que le test qui tient `packaging/sidvault.iss` d'accord
avec la fenêtre.

Côté apparence : filet entre lignes voisines, liseré d'accent au survol,
`:focus-visible` sur toutes les surfaces, transitions, barre de défilement au
thème, respect de `prefers-reduced-motion`, et dans `popup.css` un état de
survol pour des lignes qui n'en avaient aucun.

## Les mesures qui ont décidé de la conception

**La feuille construite échappe-t-elle à la CSP de la page ?** Question porteuse
de toute l'approche, mesurée dans un cadre portant `default-src 'none'` plutôt
que supposée :

| Technique                          | Sous CSP stricte |
| ---------------------------------- | ---------------- |
| `element.style`                    | appliqué         |
| `new CSSStyleSheet` + adoption     | **appliqué**     |
| balise `<style>` dans la racine    | bloquée          |
| attribut `style="…"`               | bloqué           |
| `@media` dans la feuille construite | évalué          |

La mesure confirme au passage que le raisonnement d'origine de `contenu.js`
était juste : `<style>` et l'attribut `style` sont bien tués.

**`all: initial` en ligne annule toute règle de feuille sur le même élément.**
Trouvé en vérifiant, pas en relisant. Les lignes, les boutons du panneau et
l'icône portent `all: initial` en ligne ; une déclaration en ligne l'emporte sur
toute règle de feuille. Première version mesurée : au survol le liseré montait
bien à 40,5 px — un pseudo-élément échappe au style en ligne de son élément —
mais le fond restait transparent, l'ombre valait `none` et
`transition-property` valait `all`. **La moitié du travail ne se voyait pas, et
rien ne le signalait.**

## Les arbitrages

1. **Le partage socle / feuille est une règle de sécurité, pas de style.** Tout
   ce qui tient la garantie reste sur `element.style` : `all: initial`,
   `position`, `z-index`, dimensions, et assez de couleurs pour que chaque
   surface reste lisible. La feuille ne porte que les états. Si elle n'était pas
   adoptée, les surfaces resteraient positionnées, encapsulées et lisibles —
   elles perdraient leur finition, pas leur encapsulation.

2. **La feuille ne redéclare jamais une propriété du socle.** Sinon elle produit
   une règle morte, sans erreur et invisible en relecture.

3. **Les `!important` sont admis, mais bornés aux règles d'état** visant les
   trois classes à `all: initial`. Un test refuse désormais toute règle d'état
   qui n'en porte pas.

4. **Les couleurs d'état sont neutres au thème** — un gris translucide, hors de
   tout `@media`. Le socle fige le thème à la construction ; la feuille le
   réévalue en continu. Une teinte prise dans la table claire ou sombre les
   ferait diverger dès qu'un basculement système survient panneau ouvert. Le
   désaccord devient impossible plutôt que rare.

5. **Pas de générateur de jetons.** L'extension n'a aucune étape de
   construction, et lui en ajouter une pour des couleurs serait cher payé.

## Corrigé en passant

- **Les lignes du panneau s'affichaient dans une autre police que le reste de
  l'extension.** `all: initial` remet la police à celle par défaut du
  navigateur — un romain à empattements — alors que le corps du panneau déclare
  Segoe UI. Personne n'avait choisi ça.
- **« Pas maintenant » se brisait en deux lignes** à l'intérieur de son bouton :
  trois boutons ne tiennent pas dans une invite de 310 px.
- **`summary` des entrées voisines n'avait aucune marque de focus.**

## Ce qui n'a pas été fait, et pourquoi

- **Aucune navigation au clavier.** Le panneau n'écoute toujours qu'`Escape` :
  pas de flèches, pas d'`Entrée`, pas de gestion du focus, pas de
  `role="listbox"`. C'est le manque le plus net de la surface, et il est
  volontairement hors périmètre — c'est du comportement. Conséquence à assumer :
  le `:focus-visible` ajouté au panneau n'a presque rien à styler tant que rien
  n'y donne le focus. Il sert aujourd'hui surtout la fenêtre de l'extension.
- **Ni recherche, ni filtrage, ni code TOTP depuis le panneau.** Même raison.
- **La fenêtre de bureau n'a pas été retouchée.** Elle entre dans le test de
  cohérence comme consommatrice des jetons, rien de plus.

## Ce qui reste à vérifier à la main

La suite passe (282 tests), et le rendu a été vérifié dans un navigateur réel
sur une reproduction fidèle du socle. Mais **rien de tout cela n'a été vu dans
l'extension réellement chargée** : il faut recharger l'extension dans
`chrome://extensions` — les modifications de fichiers ne prennent pas effet
autrement — puis regarder l'icône, le panneau et les deux invites sur une vraie
page, dans les deux thèmes.
