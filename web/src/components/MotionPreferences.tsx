"use client";

import { MotionConfig } from "motion/react";
import type { ReactNode } from "react";

/**
 * Relaie `prefers-reduced-motion` à tout le mouvement piloté par Motion.
 * Par défaut la bibliothèque est en `reducedMotion: "never"` : la feuille de
 * style a beau garder ses `@keyframes` sous media query, la parallaxe du
 * halo, le liseré à ressort, les bascules 3D et les révélations au scroll y
 * échappaient entièrement. `MotionConfig` étant un composant client, il ne
 * peut pas être posé directement dans `layout.tsx` — d'où cette enveloppe
 * minimale, dont c'est l'unique raison d'être.
 */
export function MotionPreferences({ children }: { children: ReactNode }) {
  return <MotionConfig reducedMotion="user">{children}</MotionConfig>;
}
