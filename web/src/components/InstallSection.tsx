"use client";

import { motion } from "motion/react";
import { Reveal } from "./Reveal";

export function InstallSection() {
  return (
    <section id="installer" className="py-24">
      <div className="mx-auto grid max-w-6xl grid-cols-1 items-center gap-12 px-8 sm:grid-cols-2">
        <Reveal>
          <div className="mb-4 inline-flex items-center gap-2.5 font-technical text-[.72rem] tracking-[.16em] text-teal uppercase">
            <span className="h-1.5 w-1.5 rounded-full bg-teal" />
            Installation
          </div>
          <h2 className="mb-4 font-display text-[1.8rem] font-bold text-balance sm:text-[2.4rem]">
            Trois commandes, un coffre.
          </h2>
          <p className="mb-8 max-w-[46ch] text-[1.02rem] text-ink-dim">
            Binaire natif Windows, aucune dépendance externe. Compilez depuis les
            sources ou récupérez la dernière release — la CLI et l&apos;agent
            démarrent sans configuration.
          </p>
          <div className="flex flex-wrap gap-3.5">
            <a
              href="https://github.com/zubulmuk92/SidVault/releases"
              className="inline-flex items-center gap-2 rounded-md bg-linear-to-br from-teal-bright to-teal px-6.5 py-3.5 text-[.92rem] font-semibold text-graphite shadow-[0_1px_0_rgba(255,255,255,.3)_inset,0_10px_24px_-14px_rgba(95,184,163,.6)] transition-transform duration-200 hover:-translate-y-0.5 hover:shadow-[0_1px_0_rgba(255,255,255,.35)_inset,0_16px_30px_-12px_rgba(95,184,163,.55)] active:translate-y-0"
            >
              Dernière release ↓
            </a>
            <a
              href="https://github.com/zubulmuk92/SidVault#readme"
              className="inline-flex items-center gap-2 rounded-md border border-hairline bg-white/[.02] px-6.5 py-3.5 text-[.92rem] font-semibold transition-all duration-200 hover:-translate-y-0.5 hover:border-teal-dim hover:text-teal"
            >
              Guide de compilation
            </a>
          </div>
        </Reveal>
        {/* La perspective doit être portée par la transformation elle-même :
            en CSS, `perspective` ne cadre que les enfants de son porteur, pas
            son propre `rotateX`. `transformPerspective` la place au bon
            endroit — le terminal se redresse alors avec un point de fuite. */}
        <motion.div
          initial={{ opacity: 0, rotateX: 22, y: 24 }}
          whileInView={{ opacity: 1, rotateX: 0, y: 0 }}
          viewport={{ once: true, margin: "-80px" }}
          transition={{ duration: 0.7, delay: 0.15, ease: [0.2, 0.65, 0.3, 0.9] }}
          style={{ transformOrigin: "50% 0%", transformPerspective: 1400 }}
        >
          <div className="overflow-hidden rounded-xl border border-hairline bg-[#0d1210] shadow-[0_30px_60px_-30px_rgba(0,0,0,.7)]">
            <div className="flex items-center gap-1.5 border-b border-hairline bg-steel-2 px-4 py-3">
              <span className="h-2.5 w-2.5 rounded-full bg-[#d97a5f]/60" />
              <span className="h-2.5 w-2.5 rounded-full bg-[#c9a24d]/60" />
              <span className="h-2.5 w-2.5 rounded-full bg-[#5fb8a3]/60" />
              <span className="ml-2 font-technical text-[.72rem] text-ink-faint">
                powershell
              </span>
            </div>
            <pre className="overflow-x-auto p-5 font-technical text-[.82rem] leading-relaxed">
              <code>
                <span className="text-ink-faint"># cloner et compiler</span>
                {"\n"}
                <span className="text-teal">git</span> clone https://github.com/zubulmuk92/SidVault
                {"\n"}
                <span className="text-teal">cargo</span> build --release
                {"\n\n"}
                <span className="text-ink-faint"># créer le coffre</span>
                {"\n"}
                <span className="text-teal">sidvault</span> init
                {"\n\n"}
                <span className="text-ink-faint"># tout reste sur cette machine</span>
                <span className="code-cursor" aria-hidden />
              </code>
            </pre>
          </div>
        </motion.div>
      </div>
    </section>
  );
}
