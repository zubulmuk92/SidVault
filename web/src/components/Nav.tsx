const LINKS = [
  { href: "#serrures", label: "Serrures" },
  { href: "#preuve", label: "Vérifié" },
  { href: "#comparaison", label: "Comparaison" },
  { href: "#installer", label: "Installer" },
];

export function Nav() {
  return (
    <header className="sticky top-0 z-50 border-b border-hairline bg-graphite/80 backdrop-blur-md">
      <div className="mx-auto flex max-w-6xl items-center justify-between px-8 py-4">
        <a
          href="#"
          className="flex items-center gap-2.5 font-display text-lg font-bold tracking-tight"
        >
          <span className="h-[22px] w-[22px] rounded-[5px] bg-linear-to-br from-teal to-teal-dim shadow-[inset_0_0_0_1px_rgba(255,255,255,.18)]" />
          SidVault
        </a>
        <nav className="hidden gap-8 font-technical text-[.82rem] text-ink-dim sm:flex">
          {LINKS.map((link) => (
            <a
              key={link.href}
              href={link.href}
              className="tracking-wide transition-colors hover:text-teal"
            >
              {link.label}
            </a>
          ))}
        </nav>
        <a
          href="#installer"
          className="rounded-[3px] border border-hairline px-4 py-2 font-technical text-[.78rem] font-medium transition-colors hover:border-teal hover:text-teal"
        >
          Télécharger ↓
        </a>
      </div>
    </header>
  );
}
