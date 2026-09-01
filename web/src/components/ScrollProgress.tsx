"use client";

import { motion, useReducedMotion, useScroll, useSpring } from "motion/react";

/**
 * Liseré de progression de lecture, en tête de page — un instrument de
 * précision plutôt qu'une barre de chargement décorative : il ne fait
 * qu'une chose, dire où on en est.
 */
export function ScrollProgress() {
  /* Même raison que dans `AmbientGlow` : la valeur vient de `useScroll`, pas
     du moteur d'animation, donc `MotionConfig` ne la couvre pas. */
  const mouvementReduit = useReducedMotion();

  const { scrollYProgress } = useScroll();
  const lisse = useSpring(scrollYProgress, { stiffness: 260, damping: 32, mass: 0.3 });

  /* On garde le liseré visible et on ne retire que le ressort : suivre
     exactement le doigt n'ajoute aucun mouvement — le liseré ne fait que
     rendre lisible un défilement que l'utilisateur produit lui-même —, alors
     que le ressort dépasse la position réelle puis y revient, et c'est ce
     rebond autonome qui pose problème. Masquer la barre coûterait un repère
     d'orientation à ceux-là mêmes qui en profitent le plus. */
  const scaleX = mouvementReduit ? scrollYProgress : lisse;

  return (
    <motion.div
      className="fixed top-0 left-0 z-[60] h-[2px] w-full origin-left bg-linear-to-r from-teal via-teal-bright to-brass"
      style={{ scaleX }}
      aria-hidden
    />
  );
}
