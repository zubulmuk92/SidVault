import { Reveal } from "./Reveal";

type Cell = boolean | string;

const ROWS: { feature: string; sidvault: Cell; bitwarden: Cell; onepassword: Cell; keepassxc: Cell }[] = [
  { feature: "Aucun serveur, aucun compte", sidvault: true, bitwarden: false, onepassword: false, keepassxc: true },
  { feature: "Déverrouillage matériel (TPM / clé USB)", sidvault: true, bitwarden: false, onepassword: "Partiel", keepassxc: "Plugin" },
  { feature: "4 facteurs indépendants, une clé maître", sidvault: true, bitwarden: false, onepassword: false, keepassxc: false },
  { feature: "Code source vérifiable (GPL)", sidvault: true, bitwarden: true, onepassword: false, keepassxc: true },
  { feature: "Zéro télémétrie", sidvault: true, bitwarden: false, onepassword: false, keepassxc: true },
];

function CellValue({ value }: { value: Cell }) {
  if (value === true) {
    return (
      <span className="inline-flex items-center gap-2 text-teal">
        <span className="h-1.5 w-1.5 rounded-full bg-teal shadow-[0_0_6px_var(--teal)]" />
        Oui
      </span>
    );
  }
  if (value === false) {
    return (
      <span className="inline-flex items-center gap-2 text-ink-faint">
        <span className="h-1.5 w-1.5 rounded-full bg-ink-faint/40" />
        Non
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-2 text-brass">
      <span className="h-1.5 w-1.5 rounded-full bg-brass shadow-[0_0_6px_var(--brass)]" />
      {value}
    </span>
  );
}

export function ComparisonTable() {
  return (
    <section id="comparaison" className="blueprint border-y border-hairline bg-steel py-24">
      <div className="mx-auto max-w-6xl px-8">
        <Reveal className="mb-12 max-w-[60ch]">
          <div className="mb-4 inline-flex items-center gap-2.5 font-technical text-[.72rem] tracking-[.16em] text-teal uppercase">
            <span className="h-1.5 w-1.5 rounded-full bg-teal" />
            Positionnement
          </div>
          <h2 className="mb-4 font-display text-[1.8rem] font-bold text-balance sm:text-[2.4rem]">
            Face aux autres coffres.
          </h2>
          <p className="text-[1.02rem] text-ink-dim">
            Ni un concurrent cloud, ni un simple fork de KeePass — SidVault occupe le
            créneau du déverrouillage multi-facteur matériel, en local strict.
          </p>
        </Reveal>
        <Reveal>
          <div className="overflow-x-auto rounded-[10px] border border-hairline bg-steel-2">
            <table className="w-full min-w-[640px] border-collapse text-left text-[.88rem]">
              <thead>
                <tr className="border-b border-hairline">
                  <th className="p-4 font-technical text-[.72rem] font-medium tracking-wide text-ink-faint uppercase">
                    Fonctionnalité
                  </th>
                  <th className="column-raised p-4 font-technical text-[.72rem] font-semibold tracking-wide text-teal uppercase">
                    SidVault
                  </th>
                  <th className="p-4 font-technical text-[.72rem] font-medium tracking-wide text-ink-faint uppercase">
                    Bitwarden
                  </th>
                  <th className="p-4 font-technical text-[.72rem] font-medium tracking-wide text-ink-faint uppercase">
                    1Password
                  </th>
                  <th className="p-4 font-technical text-[.72rem] font-medium tracking-wide text-ink-faint uppercase">
                    KeePassXC
                  </th>
                </tr>
              </thead>
              <tbody>
                {ROWS.map((row, i) => (
                  <tr
                    key={row.feature}
                    className={i !== ROWS.length - 1 ? "border-b border-hairline" : ""}
                  >
                    <td className="p-4 text-ink">{row.feature}</td>
                    <td className="column-raised bg-teal/[.04] p-4">
                      <CellValue value={row.sidvault} />
                    </td>
                    <td className="p-4">
                      <CellValue value={row.bitwarden} />
                    </td>
                    <td className="p-4">
                      <CellValue value={row.onepassword} />
                    </td>
                    <td className="p-4">
                      <CellValue value={row.keepassxc} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Reveal>
      </div>
    </section>
  );
}
