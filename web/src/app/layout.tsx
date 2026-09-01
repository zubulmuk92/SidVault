import type { Metadata, Viewport } from "next";
import { Bricolage_Grotesque, IBM_Plex_Sans, IBM_Plex_Mono } from "next/font/google";
import { AmbientGlow } from "@/components/AmbientGlow";
import { MotionPreferences } from "@/components/MotionPreferences";
import { SITE_URL } from "@/lib/site";
import "./globals.css";

const bricolage = Bricolage_Grotesque({
  variable: "--font-bricolage",
  subsets: ["latin"],
  display: "swap",
});

const plexSans = IBM_Plex_Sans({
  variable: "--font-plex-sans",
  subsets: ["latin"],
  weight: ["400", "500", "600", "700"],
  display: "swap",
});

const plexMono = IBM_Plex_Mono({
  variable: "--font-plex-mono",
  subsets: ["latin"],
  weight: ["400", "500", "600"],
  display: "swap",
});

const TITLE = "SidVault — le coffre à mots de passe qui ne parle à personne";
const DESCRIPTION =
  "SidVault chiffre, déverrouille et génère entièrement sur votre machine Windows. Argon2id, XChaCha20-Poly1305, quatre facteurs de déverrouillage, zéro appel réseau. Logiciel libre.";

export const metadata: Metadata = {
  metadataBase: new URL(SITE_URL),
  title: {
    default: TITLE,
    template: "%s — SidVault",
  },
  description: DESCRIPTION,
  keywords: [
    "gestionnaire de mots de passe",
    "password manager",
    "local-first",
    "sécurité",
    "chiffrement",
    "Windows",
    "open source",
    "Argon2id",
    "XChaCha20-Poly1305",
    "YubiKey",
    "TOTP",
  ],
  authors: [{ name: "SidVault" }],
  category: "technology",
  alternates: {
    canonical: "/",
  },
  openGraph: {
    type: "website",
    locale: "fr_FR",
    url: SITE_URL,
    siteName: "SidVault",
    title: TITLE,
    description: DESCRIPTION,
    images: [{ url: "/opengraph-image.png", width: 1200, height: 630, alt: "SidVault" }],
  },
  twitter: {
    card: "summary_large_image",
    title: TITLE,
    description: DESCRIPTION,
    images: ["/opengraph-image.png"],
  },
  robots: {
    index: true,
    follow: true,
    googleBot: {
      index: true,
      follow: true,
      "max-image-preview": "large",
      "max-snippet": -1,
    },
  },
};

export const viewport: Viewport = {
  themeColor: "#0a0e0c",
  colorScheme: "dark",
  width: "device-width",
  initialScale: 1,
};

const jsonLd = {
  "@context": "https://schema.org",
  "@type": "SoftwareApplication",
  name: "SidVault",
  applicationCategory: "SecurityApplication",
  operatingSystem: "Windows",
  description: DESCRIPTION,
  offers: {
    "@type": "Offer",
    price: "0",
    priceCurrency: "USD",
  },
  license: "https://www.gnu.org/licenses/gpl-3.0.html",
};

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html
      lang="fr"
      className={`${bricolage.variable} ${plexSans.variable} ${plexMono.variable}`}
    >
      <head>
        <script
          type="application/ld+json"
          // eslint-disable-next-line react/no-danger
          dangerouslySetInnerHTML={{ __html: JSON.stringify(jsonLd) }}
        />
      </head>
      <body className="bg-graphite font-body text-ink antialiased">
        {/* Une seule enveloppe pour toute la page, halo ambiant compris : le
            respect de `prefers-reduced-motion` est une propriété du document,
            pas une option que chaque composant animé devrait re-déclarer. */}
        <MotionPreferences>
          <AmbientGlow />
          {children}
        </MotionPreferences>
      </body>
    </html>
  );
}
