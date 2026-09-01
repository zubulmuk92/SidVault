import Image from "next/image";
import { cheminPublic } from "@/lib/site";

export function Footer() {
  return (
    <footer className="border-t border-hairline py-10">
      <div className="mx-auto flex max-w-6xl flex-col items-center gap-3 px-8 text-center">
        <a
          href="#"
          className="flex items-center gap-2.5 font-display text-base font-bold tracking-tight"
        >
          <Image
            src={cheminPublic("/logo.png")}
            alt=""
            width={34}
            height={34}
            className="rounded-full"
          />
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
