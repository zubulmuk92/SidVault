export function Footer() {
  return (
    <footer className="border-t border-hairline py-10">
      <div className="mx-auto flex max-w-6xl flex-col items-center gap-3 px-8 text-center">
        <a
          href="#"
          className="flex items-center gap-2.5 font-display text-base font-bold tracking-tight"
        >
          <span className="h-[18px] w-[18px] rounded-[4px] bg-linear-to-br from-teal to-teal-dim shadow-[inset_0_0_0_1px_rgba(255,255,255,.18)]" />
          SidVault
        </a>
        <p className="font-technical text-[.76rem] text-ink-faint">
          Logiciel libre sous GPL-3.0-or-later.
        </p>
        <p className="font-technical text-[.76rem] text-ink-faint">
          Projet indépendant, pas encore audité par un tiers — le code source est
          ouvert à la relecture.
        </p>
      </div>
    </footer>
  );
}
