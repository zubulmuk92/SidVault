"use client";

import { motion, useReducedMotion, useScroll, useSpring, useTransform } from "motion/react";

/**
 * Halo plein écran, fixe, dont la position dérive doucement avec le
 * scroll — l'atmosphère de la page respire sans qu'aucune section n'ait à
 * porter elle-même l'effet.
 */
export function AmbientGlow() {
  /* `MotionConfig reducedMotion="user"` ne suffit pas ici : il neutralise le
     moteur d'animation, alors que `useTransform` écrit directement dans la
     motion value. Le halo continuerait donc de dériver malgré la préférence.
     La garde doit être explicite — et le hook appelé inconditionnellement,
     seule sa valeur décide. */
  const mouvementReduit = useReducedMotion();

  const { scrollYProgress } = useScroll();
  const eased = useSpring(scrollYProgress, { stiffness: 60, damping: 20, mass: 0.5 });
  const glowY = useTransform(eased, [0, 1], ["6%", "70%"]);

  return (
    <motion.div
      className="ambient-glow"
      /* Sous préférence réduite, le halo est figé à sa position de départ :
         l'ambiance colorée reste, seule la dérive disparaît. */
      style={{ ["--ambient-y" as string]: mouvementReduit ? "6%" : glowY }}
      aria-hidden
    />
  );
}
