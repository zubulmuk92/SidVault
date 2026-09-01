// Deux retouches que `next build --output export` ne fait pas lui-même et dont
// GitHub Pages a besoin. Le script tourne dans la construction locale comme
// dans celle de la CI : ce qu'on teste en local est exactement ce qui est
// publié.
import { copyFile, writeFile, access } from "node:fs/promises";
import { join } from "node:path";

const out = join(import.meta.dirname, "..", "out");

// 1. Pages devine le type MIME à partir de l'extension du fichier. La route
//    `opengraph-image.tsx` s'exporte sous le nom `opengraph-image`, sans
//    extension : servi en `application/octet-stream`, aucun crawler social ne
//    l'accepte comme image. On en dépose une copie nommée `.png`, celle que
//    les métadonnées annoncent.
const source = join(out, "opengraph-image");
try {
  await access(source);
} catch {
  throw new Error(
    `${source} est absent : la route /opengraph-image n'a pas été exportée, ` +
      "les métadonnées Open Graph pointeraient dans le vide.",
  );
}
await copyFile(source, join(out, "opengraph-image.png"));

// 2. Sans ce fichier, un Pages configuré en publication depuis une branche
//    passe le dossier à Jekyll, qui ignore tout répertoire commençant par un
//    souligné — donc tout `_next/`, donc le site entier.
await writeFile(join(out, ".nojekyll"), "");

console.log("out/ finalisé : opengraph-image.png, .nojekyll");
