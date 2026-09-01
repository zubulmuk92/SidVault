import { PasswordIcon, RecoveryIcon, TpmIcon, YubikeyIcon } from "./icons";
import { Reveal, RevealGroup, RevealItem } from "./Reveal";
import { TiltCard } from "./TiltCard";

const SLOTS = [
  {
    Icon: PasswordIcon,
    title: "Mot de passe + fichier-clé",
    body: "Le facteur du quotidien. Argon2id calibré sur votre machine, le fichier-clé jouant le rôle de poivre — obligatoire tant qu'une machine n'est pas enrôlée.",
  },
  {
    Icon: RecoveryIcon,
    title: "Clé de récupération",
    body: "Remise sur papier à la création, jamais réaffichée. Elle ouvre le coffre seule — le dernier recours si tout le reste est perdu.",
  },
  {
    Icon: TpmIcon,
    title: "TPM · Windows Hello",
    body: "Un secret scellé matériellement pour la machine enrôlée : un geste biométrique remplace la saisie, sans jamais quitter la puce.",
  },
  {
    Icon: YubikeyIcon,
    title: "YubiKey",
    body: "Challenge-response HMAC-SHA1 : le sel du coffre sert de défi, la réponse du périphérique entre dans la dérivation — un second facteur physique.",
  },
];

export function KeySlots() {
  return (
    <section id="serrures" className="blueprint border-y border-hairline bg-steel py-24">
      <div className="mx-auto max-w-6xl px-8">
        <Reveal className="mb-12 max-w-[60ch]">
          <div className="mb-4 inline-flex items-center gap-2.5 font-technical text-[.72rem] tracking-[.16em] text-teal uppercase">
            <span className="h-1.5 w-1.5 rounded-full bg-teal" />
            Architecture
          </div>
          <h2 className="mb-4 font-display text-[1.8rem] font-bold text-balance sm:text-[2.4rem]">
            Un coffre, quatre façons de l&apos;ouvrir.
          </h2>
          <p className="text-[1.02rem] text-ink-dim">
            Sur le modèle LUKS : la clé qui protège vos données n&apos;est jamais dérivée
            du facteur que vous présentez — elle est enveloppée une fois par méthode.
            Changer de mot de passe ne rechiffre rien ; perdre un facteur n&apos;en
            compromet aucun autre.
          </p>
        </Reveal>
        <RevealGroup className="grid grid-cols-1 gap-px overflow-hidden rounded-[10px] border border-hairline bg-hairline sm:grid-cols-2 lg:grid-cols-4">
          {SLOTS.map(({ Icon, title, body }) => (
            <RevealItem key={title}>
              <TiltCard
                max={5}
                className="group flex h-full flex-col gap-4 bg-steel-2 p-7 pb-6.5 transition-colors duration-250 hover:bg-[#1c2622]"
              >
                <span className="absolute top-0 left-0 right-0 h-0.5 origin-left scale-x-0 bg-teal transition-transform duration-300 group-hover:scale-x-100" />
                <div className="flex h-10 w-10 items-center justify-center rounded-[9px] border border-hairline bg-linear-to-br from-teal/16 to-teal/2 text-teal [transform:translateZ(18px)]">
                  <Icon className="h-[19px] w-[19px]" />
                </div>
                <h3 className="font-body text-[1.02rem] font-semibold [transform:translateZ(18px)]">
                  {title}
                </h3>
                <p className="text-[.86rem] leading-relaxed text-ink-dim [transform:translateZ(12px)]">
                  {body}
                </p>
              </TiltCard>
            </RevealItem>
          ))}
        </RevealGroup>
      </div>
    </section>
  );
}
