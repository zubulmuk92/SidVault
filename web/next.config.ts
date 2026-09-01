import type { NextConfig } from "next";
import { BASE_PATH } from "./src/lib/site";

const nextConfig: NextConfig = {
  // GitHub Pages ne sert que des fichiers déjà écrits sur disque : `next build`
  // doit produire un `out/` complet, sans serveur Node derrière.
  output: "export",
  // Le site vit dans un sous-chemin du domaine github.io, donc tout ce que Next
  // préfixe lui-même — `<Link>`, `next/image`, les assets `_next` — doit
  // connaître ce préfixe, sinon la page se charge nue.
  basePath: BASE_PATH,
  // L'optimisation d'images à la demande suppose un serveur qui redimensionne à
  // la volée ; en export statique il faut la désactiver explicitement.
  images: { unoptimized: true },
};

export default nextConfig;
