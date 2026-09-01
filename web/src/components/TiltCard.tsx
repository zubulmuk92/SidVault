"use client";

import { motion, useMotionValue, useSpring, useTransform } from "motion/react";
import { useRef } from "react";
import type { PointerEvent, ReactNode } from "react";

/**
 * Bascule 3D légère au survol, pilotée par la position du curseur — même
 * principe que `VaultRig`, mais pour une seule plaque plane plutôt qu'une
 * pile. La carte porte sa propre perspective (`transformPerspective`) plutôt
 * que de l'attendre d'un parent : `perspective` ne s'applique qu'aux enfants
 * directs, et rien ne garantit qu'un composant d'animation ne viendra pas
 * s'intercaler entre la grille et la carte.
 */
export function TiltCard({
  children,
  className,
  max = 6,
}: {
  children: ReactNode;
  className?: string;
  max?: number;
}) {
  const px = useMotionValue(0);
  const py = useMotionValue(0);
  const springX = useSpring(px, { stiffness: 220, damping: 22, mass: 0.4 });
  const springY = useSpring(py, { stiffness: 220, damping: 22, mass: 0.4 });

  const rotateX = useTransform(springY, (v) => `${-v * max}deg`);
  const rotateY = useTransform(springX, (v) => `${v * max}deg`);
  const glowX = useTransform(springX, (v) => `${50 + v * 60}%`);
  const glowY = useTransform(springY, (v) => `${50 + v * 60}%`);

  /* Géométrie relevée une seule fois, à l'entrée du curseur. On ne remesure
     pas à chaque mouvement pour deux raisons : `getBoundingClientRect()`
     force un reflow synchrone (multiplié par le nombre de cartes d'une
     grille), et il rendrait la boîte de l'élément *déjà incliné* — la mesure
     se recouplerait à sa propre sortie et la bascule se mettrait à vibrer sur
     les bords. La carte ne bouge pas dans le flux pendant le survol, la
     mesure d'entrée reste donc valable. */
  const boite = useRef<DOMRect | null>(null);

  function handlePointerEnter(e: PointerEvent<HTMLDivElement>) {
    if (e.pointerType !== "mouse") return;
    boite.current = e.currentTarget.getBoundingClientRect();
  }

  function handlePointerMove(e: PointerEvent<HTMLDivElement>) {
    /* Un défilement tactile passe par-dessus la carte sans intention de la
       viser : seul un vrai curseur déclenche la bascule. */
    if (e.pointerType !== "mouse") return;
    const rect = boite.current;
    if (!rect) return;
    px.set((e.clientX - rect.left) / rect.width - 0.5);
    py.set((e.clientY - rect.top) / rect.height - 0.5);
  }

  function handlePointerLeave() {
    boite.current = null;
    px.set(0);
    py.set(0);
  }

  return (
    <motion.div
      className={`tilt-card relative ${className ?? ""}`}
      style={{ rotateX, rotateY, transformPerspective: 1100 }}
      onPointerEnter={handlePointerEnter}
      onPointerMove={handlePointerMove}
      onPointerLeave={handlePointerLeave}
    >
      <motion.span
        className="tilt-card-glow pointer-events-none absolute inset-0 opacity-0 transition-opacity duration-300"
        style={{
          ["--tilt-glow-x" as string]: glowX,
          ["--tilt-glow-y" as string]: glowY,
        }}
      />
      {children}
    </motion.div>
  );
}
