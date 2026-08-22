import { ImageResponse } from "next/og";

export const size = { width: 1200, height: 630 };
export const contentType = "image/png";

export default function Image() {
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
          <div
            style={{
              width: 40,
              height: 40,
              borderRadius: 10,
              background: "linear-gradient(155deg, #5fb8a3, #3a7a6a)",
            }}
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
