import { Reveal } from "./Reveal";
import { VaultRig } from "./VaultRig";

export function Hero() {
  return (
    <div className="mx-auto grid max-w-6xl grid-cols-1 items-center gap-8 px-8 pt-22 pb-16 sm:grid-cols-[1.05fr_.95fr] sm:pt-24">
      <Reveal>
        <div className="mb-6 inline-flex items-center gap-2.5 font-technical text-[.72rem] tracking-[.16em] text-teal uppercase">
          <span className="h-1.5 w-1.5 rounded-full bg-teal shadow-[0_0_8px_var(--teal)]" />
          Local · Windows · GPL-3.0
        </div>
        <h1 className="mb-6 font-display text-[2.6rem] leading-[1.02] font-bold tracking-tight text-balance sm:text-[3.4rem] lg:text-[4.1rem]">
          Un coffre à mots de passe qui ne parle <span className="text-teal">à personne</span>.
        </h1>
        <p className="mb-9 max-w-[46ch] text-lg text-ink-dim">
          SidVault chiffre, déverrouille et génère entièrement sur votre machine. Aucun
          serveur, aucune télémétrie, aucun appel réseau — même le mécanisme de mise à
          jour n&apos;existe pas.
        </p>
        <div className="mb-10 flex flex-wrap gap-3.5">
          <a
            href="#installer"
            className="inline-flex items-center gap-2 rounded-md bg-linear-to-br from-teal-bright to-teal px-6.5 py-3.5 text-[.92rem] font-semibold text-graphite shadow-[0_1px_0_rgba(255,255,255,.3)_inset,0_10px_24px_-14px_rgba(95,184,163,.6)] transition-transform duration-200 hover:-translate-y-0.5 hover:shadow-[0_1px_0_rgba(255,255,255,.35)_inset,0_16px_30px_-12px_rgba(95,184,163,.55)] active:translate-y-0"
          >
            Installer sur Windows
          </a>
          <a
            href="https://github.com/zubulmuk92/SidVault"
            className="inline-flex items-center gap-2 rounded-md border border-hairline bg-white/[.02] px-6.5 py-3.5 text-[.92rem] font-semibold transition-all duration-200 hover:-translate-y-0.5 hover:border-teal-dim hover:text-teal"
          >
            Voir le code source
          </a>
        </div>
        <div className="flex flex-wrap gap-7 font-technical text-[.78rem] text-ink-faint">
          <div>
            <b className="font-semibold text-ink">Argon2id</b> · dérivation de clé
          </div>
          <div>
            <b className="font-semibold text-ink">XChaCha20-Poly1305</b> · chiffrement
          </div>
          <div>
            <b className="font-semibold text-ink">4</b> facteurs de déverrouillage
          </div>
        </div>
      </Reveal>
      <Reveal delay={0.15} className="order-first sm:order-none">
        <VaultRig />
      </Reveal>
    </div>
  );
}
