// Une seule source pour l'adresse publique du site : `next.config.ts` en tire
// le `basePath`, les métadonnées (canonical, sitemap, robots) en tirent les URL
// absolues. Changer d'hébergement ne doit se toucher qu'ici.
export const SITE_URL = "https://zubulmuk92.github.io/SidVault";

/**
 * Le sous-chemin où le site est servi — `/SidVault` sur des Project Pages,
 * chaîne vide à la racine d'un domaine. Next attend exactement cette forme
 * pour `basePath` : préfixe sans barre finale, ou rien du tout.
 */
export const BASE_PATH = new URL(SITE_URL).pathname.replace(/\/+$/, "");

/**
 * Préfixe un chemin de `public/` du `basePath`. `next/image` ne s'en charge pas
 * lui-même quand l'optimisation est désactivée (`images.unoptimized`, imposé par
 * l'export statique) : le `src` sortirait à la racine du domaine, soit un 404
 * sur un site servi depuis un sous-chemin.
 */
export function cheminPublic(chemin: string): string {
  return `${BASE_PATH}${chemin}`;
}
