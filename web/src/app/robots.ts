import type { MetadataRoute } from "next";
import { SITE_URL } from "@/lib/site";

// Écrit une fois à la construction, comme tout le reste du site exporté.
export const dynamic = "force-static";

export default function robots(): MetadataRoute.Robots {
  return {
    rules: {
      userAgent: "*",
      allow: "/",
    },
    sitemap: `${SITE_URL}/sitemap.xml`,
  };
}
