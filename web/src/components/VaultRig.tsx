"use client";

import { motion, useMotionValue, useSpring, useTransform } from "motion/react";
import type { PointerEvent } from "react";
import { PasswordIcon, RecoveryIcon, TpmIcon, YubikeyIcon } from "./icons";

const BASE_X = 58;
const BASE_Z = -38;

const PLATES = [
  { n: "01", label: "MOT DE PASSE + FICHIER-CLÉ", Icon: PasswordIcon, cls: "vault-plate-0" },
  { n: "02", label: "CLÉ DE RÉCUPÉRATION", Icon: RecoveryIcon, cls: "vault-plate-1" },
  { n: "03", label: "TPM · WINDOWS HELLO", Icon: TpmIcon, cls: "vault-plate-2" },
  { n: "04", label: "YUBIKEY", Icon: YubikeyIcon, cls: "vault-plate-3" },
];

export function VaultRig() {
  const px = useMotionValue(0);
  const py = useMotionValue(0);
  const springX = useSpring(px, { stiffness: 120, damping: 14, mass: 0.6 });
  const springY = useSpring(py, { stiffness: 120, damping: 14, mass: 0.6 });

  const rotateX = useTransform(springY, (v) => `${BASE_X - v * 22}deg`);
  const rotateZ = useTransform(springX, (v) => `${BASE_Z + v * 26}deg`);

  function handlePointerMove(e: PointerEvent<HTMLDivElement>) {
    const rect = e.currentTarget.getBoundingClientRect();
    px.set((e.clientX - rect.left) / rect.width - 0.5);
    py.set((e.clientY - rect.top) / rect.height - 0.5);
  }

  function handlePointerLeave() {
    px.set(0);
    py.set(0);
  }

  return (
    <div
      className="vault-stage relative flex h-[420px] items-center justify-center sm:h-[460px]"
      onPointerMove={handlePointerMove}
      onPointerLeave={handlePointerLeave}
    >
      <motion.div
        className="vault-rig relative h-[280px] w-[280px]"
        style={{ rotateX, rotateZ }}
      >
        <div className="vault-ring" />
        {PLATES.map(({ n, label, Icon, cls }) => (
          <div
            key={n}
            className={`vault-plate absolute inset-0 flex flex-col items-start justify-between rounded-2xl border border-white/[.09] p-[18px_20px] ${cls} ${
              cls === "vault-plate-3" ? "text-graphite" : "text-white/80"
            }`}
          >
            <Icon
              className={`h-5 w-5 [transform:translateZ(1px)] ${
                cls === "vault-plate-3" ? "text-graphite/75" : "text-white/80"
              }`}
            />
            <div className="[transform:translateZ(1px)]">
              <span
                className={`mb-[3px] block font-technical text-[.58rem] ${
                  cls === "vault-plate-3" ? "text-graphite/50" : "text-white/40"
                }`}
              >
                {n}
              </span>
              <span
                className={`font-technical text-[.64rem] tracking-wide ${
                  cls === "vault-plate-3" ? "font-semibold text-graphite" : "text-white/80"
                }`}
              >
                {label}
              </span>
            </div>
          </div>
        ))}
        <div className="vault-core absolute top-1/2 left-1/2 h-[52px] w-[52px] -translate-x-1/2 -translate-y-1/2 rounded-full" />
      </motion.div>
      <p className="absolute bottom-0.5 left-0 right-0 text-center font-technical text-[.7rem] tracking-wide text-ink-faint">
        quatre serrures, une seule clé de coffre
      </p>
    </div>
  );
}
