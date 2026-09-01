import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { ImageResponse } from "next/og";

// L'image est la même à chaque requête : en export statique, Next exige que
// la route le déclare pour l'écrire une fois sur disque au lieu de la rendre
// à la demande.
export const dynamic = "force-static";
export const size = { width: 1200, height: 630 };
export const contentType = "image/png";
export const alt = "SidVault";

export default async function Image() {
  const logo = await readFile(join(process.cwd(), "public", "logo.png"));
  const logoSrc = `data:image/png;base64,${logo.toString("base64")}`;

  return new ImageResponse(
    (
      <div
        style={{
          width: "100%",
          height: "100%",
          display: "flex",
          flexDirection: "column",
          justifyContent: "center",
          padding: "80px",
          background: "#0a0e0c",
          backgroundImage:
            "radial-gradient(ellipse at 30% 30%, rgba(95,184,163,0.22), transparent 55%)",
        }}
      >
        <div
          style={{
            display: "flex",
            alignItems: "center",
            gap: 16,
            marginBottom: 40,
          }}
        >
          <img
            src={logoSrc}
            width={48}
            height={48}
            style={{ borderRadius: "50%" }}
          />
          <div style={{ fontSize: 40, fontWeight: 700, color: "#e9efec" }}>
            SidVault
          </div>
        </div>
        <div
          style={{
            display: "flex",
            flexWrap: "wrap",
            fontSize: 56,
            fontWeight: 700,
            color: "#e9efec",
            lineHeight: 1.1,
            maxWidth: 900,
          }}
        >
          <span>Un coffre à mots de passe qui ne parle à&nbsp;</span>
          <span style={{ color: "#5fb8a3" }}>personne.</span>
        </div>
        <div
          style={{
            marginTop: 32,
            fontSize: 26,
            color: "#9fb0aa",
            maxWidth: 820,
          }}
        >
          Chiffrement local, quatre facteurs de déverrouillage, zéro appel réseau.
        </div>
      </div>
    ),
    { ...size }
  );
}
