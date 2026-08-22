type IconProps = {
  className?: string;
};

const base = {
  viewBox: "0 0 24 24",
  fill: "none",
  stroke: "currentColor",
  strokeWidth: 1.6,
  strokeLinecap: "round" as const,
  strokeLinejoin: "round" as const,
};

export function PasswordIcon({ className }: IconProps) {
  return (
    <svg {...base} className={className} aria-hidden="true">
      <circle cx="8" cy="15" r="4" />
      <path d="M11 12l8-8M16 4l3 3M13 7l2 2" />
    </svg>
  );
}

export function RecoveryIcon({ className }: IconProps) {
  return (
    <svg {...base} className={className} aria-hidden="true">
      <path d="M6 4h9l4 4v12H6z" />
      <path d="M15 4v4h4M9 12h6M9 15.5h6M9 9h3" />
    </svg>
  );
}

export function TpmIcon({ className }: IconProps) {
  return (
    <svg {...base} className={className} aria-hidden="true">
      <rect x="7" y="7" width="10" height="10" rx="1.5" />
      <path d="M12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M19 5l-2 2M7 17l-2 2" />
    </svg>
  );
}

export function YubikeyIcon({ className }: IconProps) {
  return (
    <svg {...base} className={className} aria-hidden="true">
      <rect x="4" y="9" width="6" height="11" rx="1.5" />
      <path d="M7 9V6a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v3M7 13h0M7 16h0" />
    </svg>
  );
}
