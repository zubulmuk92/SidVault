/*
 * Les icônes de l'application, dessinées ici même.
 *
 * Aucune police d'icônes, aucune image, aucune ressource distante : la
 * Content-Security-Policy de `tauri.conf.json` les interdirait, et une police
 * téléchargée serait de toute façon une dépendance de plus pour dessiner un
 * cadenas. Chaque icône est une liste de formes SVG sur une grille de 24, en
 * trait de la couleur du texte (`currentColor`), construite par
 * `createElementNS` : jamais `innerHTML`.
 */

const SVG = "http://www.w3.org/2000/svg";

/** Formes de chaque icône : [balise, attributs]. Trait seul, sans remplissage. */
const FORMES = {
  copie: [
    ["rect", { x: 9, y: 9, width: 11, height: 11, rx: 2 }],
    ["path", { d: "M5 15H4.5A1.5 1.5 0 0 1 3 13.5v-9A1.5 1.5 0 0 1 4.5 3h9A1.5 1.5 0 0 1 15 4.5V5" }],
  ],
  utilisateur: [
    ["circle", { cx: 12, cy: 8, r: 4 }],
    ["path", { d: "M4 21c0-4 3.6-6.5 8-6.5s8 2.5 8 6.5" }],
  ],
  cle: [
    ["circle", { cx: 7.5, cy: 15.5, r: 4.5 }],
    ["path", { d: "M10.7 12.3 20 3M16 7l3 3M13.5 9.5l2 2" }],
  ],
  cadenas: [
    ["rect", { x: 4.5, y: 11, width: 15, height: 10, rx: 2.5 }],
    ["path", { d: "M8 11V7.5a4 4 0 0 1 8 0V11" }],
  ],
  plus: [["path", { d: "M12 5v14M5 12h14" }]],
  reglages: [
    ["path", { d: "M4 6h9M17 6h3M4 12h3M11 12h9M4 18h11M19 18h1" }],
    ["circle", { cx: 15, cy: 6, r: 2 }],
    ["circle", { cx: 9, cy: 12, r: 2 }],
    ["circle", { cx: 17, cy: 18, r: 2 }],
  ],
  recherche: [
    ["circle", { cx: 11, cy: 11, r: 6.5 }],
    ["path", { d: "m20 20-4.4-4.4" }],
  ],
  oeil: [
    ["path", { d: "M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12Z" }],
    ["circle", { cx: 12, cy: 12, r: 3 }],
  ],
  "oeil-barre": [
    ["path", { d: "M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12Z" }],
    ["circle", { cx: 12, cy: 12, r: 3 }],
    ["path", { d: "M4 4l16 16" }],
  ],
  crayon: [["path", { d: "M4 20h4L19 9a2.1 2.1 0 0 0-3-3L5 17v3ZM14.5 7.5l2 2" }]],
  corbeille: [["path", { d: "M4 7h16M9.5 7V4.5h5V7M6.5 7l1 13h9l1-13M10 11v5M14 11v5" }]],
  verifie: [["path", { d: "m5 12.5 4.5 4.5L19 7.5" }]],
  actualiser: [["path", { d: "M20 12a8 8 0 1 1-2.3-5.6M20 4v5h-5" }]],
  bouclier: [
    ["path", { d: "M12 3 19.5 6v5.5c0 4.6-3.2 8.2-7.5 9.5-4.3-1.3-7.5-4.9-7.5-9.5V6L12 3Z" }],
    ["path", { d: "m9 12 2 2 4-4" }],
  ],
  de: [
    ["rect", { x: 4, y: 4, width: 16, height: 16, rx: 3.5 }],
    ["circle", { cx: 9, cy: 9, r: 0.6 }],
    ["circle", { cx: 15, cy: 15, r: 0.6 }],
    ["circle", { cx: 15, cy: 9, r: 0.6 }],
    ["circle", { cx: 9, cy: 15, r: 0.6 }],
    ["circle", { cx: 12, cy: 12, r: 0.6 }],
  ],
  telecharger: [["path", { d: "M12 4v11M7.5 10.5 12 15l4.5-4.5M5 20h14" }]],
  ecran: [
    ["rect", { x: 3, y: 4, width: 18, height: 12, rx: 2 }],
    ["path", { d: "M8.5 20h7M12 16v4" }],
  ],
  portefeuille: [
    ["rect", { x: 3, y: 6, width: 18, height: 14, rx: 2.5 }],
    ["path", { d: "M3 10h18M6 6l9-3 1.2 3" }],
    ["circle", { cx: 16.5, cy: 15, r: 1 }],
  ],
  navigateur: [
    ["rect", { x: 3, y: 4, width: 18, height: 16, rx: 2.5 }],
    ["path", { d: "M3 9h18M6.5 6.5h.01M9 6.5h.01" }],
  ],
  empreinte: [
    [
      "path",
      {
        d: "M7 9.5a5 5 0 0 1 10 0c0 3-.5 5.5-1.5 8M12 9.5c0 3.5-.6 6.5-2 9.5M9.5 10c0 2.8-.5 5-1.6 7.2M14.5 10c0 1.4-.1 2.8-.4 4.1M5 13c.3-1 .4-2.1.4-3.4a6.6 6.6 0 0 1 11.8-4",
      },
    ],
  ],
  horloge: [
    ["circle", { cx: 12, cy: 12, r: 8.5 }],
    ["path", { d: "M12 7.5V12l3 2" }],
  ],
  dossier: [["path", { d: "M3.5 7a1.5 1.5 0 0 1 1.5-1.5h4.5l2 2H19a1.5 1.5 0 0 1 1.5 1.5v8.5A1.5 1.5 0 0 1 19 19H5a1.5 1.5 0 0 1-1.5-1.5Z" }]],
  note: [["path", { d: "M6 3.5h8.5L19 8v12.5H6ZM14 3.5V8.5h5M9 13h6M9 16.5h6" }]],
  fermer: [["path", { d: "M6 6l12 12M18 6 6 18" }]],
};

/**
 * Construit une icône.
 *
 * @param {string} nom une clé de `FORMES`.
 * @param {number} [taille] côté en pixels, 16 par défaut.
 * @returns {SVGSVGElement}
 */
export function icone(nom, taille = 16) {
  const svg = document.createElementNS(SVG, "svg");
  svg.setAttribute("class", `icone icone-${nom}`);
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("width", String(taille));
  svg.setAttribute("height", String(taille));
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("focusable", "false");
  for (const [balise, attributs] of FORMES[nom] ?? []) {
    const forme = document.createElementNS(SVG, balise);
    for (const [cle, valeur] of Object.entries(attributs)) forme.setAttribute(cle, String(valeur));
    svg.append(forme);
  }
  return svg;
}

/** Remplace le contenu d'un bouton par une icône suivie, si donné, d'un libellé. */
export function habiller(bouton, nom, libelle) {
  bouton.replaceChildren(icone(nom));
  if (libelle) {
    const texte = document.createElement("span");
    texte.textContent = libelle;
    bouton.append(texte);
  }
  return bouton;
}

/**
 * Couleurs des avatars, la même gamme que l'extension
 * (`extension/src/contenu/theme-sidvault.js`, `AVATARS`) : un compte a la même
 * couleur dans l'application, dans la fenêtre de l'extension et dans le panneau
 * des pages. La couleur est posée par classe (`avatar-0` à `avatar-7`), jamais
 * par un style en ligne que la CSP refuserait.
 */
export const NOMBRE_AVATARS = 8;

export function rangAvatar(texte) {
  let h = 0;
  for (const c of String(texte ?? "")) h = (h * 31 + c.codePointAt(0)) % 997;
  return h % NOMBRE_AVATARS;
}

/** Avatar à l'initiale d'un compte. */
export function avatar(texte, grand = false) {
  const propre = String(texte || "?").trim();
  const a = document.createElement("span");
  a.className = `avatar avatar-${rangAvatar(propre)}${grand ? " grand" : ""}`;
  a.setAttribute("aria-hidden", "true");
  a.textContent = ([...propre][0] ?? "?").toUpperCase();
  return a;
}
