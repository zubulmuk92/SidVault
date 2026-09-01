import { Reveal, RevealGroup, RevealItem } from "./Reveal";
import { TiltCard } from "./TiltCard";

const STATS = [
  { value: "0", unit: "octet", label: "envoyé sur le réseau" },
  { value: "100", unit: "% Rust", label: "mémoire sûre par construction" },
  { value: "AES-256", unit: "", label: "grade, sur XChaCha20-Poly1305" },
  { value: "4", unit: "facteurs", label: "aucun ne dérive la clé maître" },
];

export function ProofStats() {
  return (
    <section id="preuve" className="py-24">
      <div className="mx-auto max-w-6xl px-8">
        <Reveal className="mb-12 max-w-[60ch]">
          <div className="mb-4 inline-flex items-center gap-2.5 font-technical text-[.72rem] tracking-[.16em] text-teal uppercase">
            <span className="h-1.5 w-1.5 rounded-full bg-teal" />
            Vérifiable
          </div>
          <h2 className="mb-4 font-display text-[1.8rem] font-bold text-balance sm:text-[2.4rem]">
            Pas de promesse, du code source.
          </h2>
          <p className="text-[1.02rem] text-ink-dim">
            SidVault n&apos;a rien à cacher parce qu&apos;il n&apos;a rien à envoyer. Le
            dépôt entier — cœur cryptographique, CLI, agent système — est public sous
            GPL-3.0-or-later.
          </p>
        </Reveal>
        <RevealGroup className="grid grid-cols-1 gap-px overflow-hidden rounded-[10px] border border-hairline bg-hairline sm:grid-cols-2 lg:grid-cols-4">
          {STATS.map(({ value, unit, label }) => (
            <RevealItem key={label}>
              <TiltCard max={5} className="h-full bg-steel-2 p-7">
                <div className="engraved mb-1.5 font-display text-[2rem] font-bold text-teal [transform:translateZ(16px)] sm:text-[2.3rem]">
                  {value}
                  {unit && (
                    <span className="ml-1.5 font-technical text-[.9rem] font-normal text-ink-faint">
                      {unit}
                    </span>
                  )}
                </div>
                <p className="text-[.86rem] text-ink-dim [transform:translateZ(8px)]">{label}</p>
              </TiltCard>
            </RevealItem>
          ))}
        </RevealGroup>
      </div>
    </section>
  );
}
