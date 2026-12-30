import type { ReactNode } from "react";

export type IconName =
  | "dashboard"
  | "bolt"
  | "network"
  | "pulse"
  | "sun"
  | "moon"
  | "info"
  | "key"
  | "shield"
  | "shieldCheck"
  | "layers"
  | "cloud"
  | "check"
  | "copy"
  | "external"
  | "power"
  | "close"
  | "github"
  | "tag"
  | "message"
  | "alert";

const ICONS: Record<IconName, ReactNode> = {
  dashboard: (
    <>
      <rect x="3" y="3" width="7" height="7" rx="1.5" />
      <rect x="14" y="3" width="7" height="7" rx="1.5" />
      <rect x="3" y="14" width="7" height="7" rx="1.5" />
      <rect x="14" y="14" width="7" height="7" rx="1.5" />
    </>
  ),
  bolt: <path d="M13 2 4.5 13.5H11l-1 8.5L19.5 10H13l1-8z" />,
  network: (
    <>
      <circle cx="12" cy="12" r="9.5" />
      <path d="M2.8 12h18.4" />
      <path d="M12 2.5c2.7 2.6 4.2 5.9 4.2 9.5s-1.5 6.9-4.2 9.5c-2.7-2.6-4.2-5.9-4.2-9.5s1.5-6.9 4.2-9.5z" />
    </>
  ),
  pulse: <path d="M2.5 12h4l2.8 7 5.4-14 2.8 7h4" />,
  sun: (
    <>
      <circle cx="12" cy="12" r="4" />
      <path d="M12 2v2.2M12 19.8V22M4.9 4.9l1.6 1.6M17.5 17.5l1.6 1.6M2 12h2.2M19.8 12H22M4.9 19.1l1.6-1.6M17.5 6.5l1.6-1.6" />
    </>
  ),
  moon: <path d="M20.8 13.2A8.8 8.8 0 1 1 10.8 3.2a6.9 6.9 0 0 0 10 10z" />,
  info: (
    <>
      <circle cx="12" cy="12" r="9.5" />
      <path d="M12 11v5.2" />
      <path d="M12 7.6h.01" />
    </>
  ),
  key: (
    <>
      <circle cx="7.8" cy="15.8" r="3.8" />
      <path d="m10.7 13 8.8-8.8" />
      <path d="m16.2 7.5 2.3 2.3M18.8 4.9l2.3 2.3" />
    </>
  ),
  shield: <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />,
  shieldCheck: (
    <>
      <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
      <path d="m8.8 12.2 2.2 2.2 4.4-4.8" />
    </>
  ),
  layers: (
    <>
      <path d="m12 2.8 9.2 4.8L12 12.4 2.8 7.6 12 2.8z" />
      <path d="m3.5 12.2 8.5 4.4 8.5-4.4" />
      <path d="m3.5 16.6 8.5 4.4 8.5-4.4" />
    </>
  ),
  cloud: <path d="M17.5 18.5H7a4.7 4.7 0 0 1-.7-9.35 6.3 6.3 0 0 1 12.2 1.55 3.9 3.9 0 0 1-1 7.8z" />,
  check: <path d="m4.5 12.5 5 5 10-11" />,
  copy: (
    <>
      <rect x="8.5" y="8.5" width="12" height="12" rx="2" />
      <path d="M15.5 8.5V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v7.5a2 2 0 0 0 2 2h2.5" />
    </>
  ),
  external: (
    <>
      <path d="M14 4h6v6" />
      <path d="M20 4 11 13" />
      <path d="M19 14.5V18a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2h3.5" />
    </>
  ),
  power: (
    <>
      <path d="M12 2.8v9" />
      <path d="M18.2 6.5a9 9 0 1 1-12.4 0" />
    </>
  ),
  close: <path d="M6 6l12 12M18 6 6 18" />,
  github: (
    <path
      fill="currentColor"
      stroke="none"
      d="M12 .7C5.7.7.6 5.8.6 12.1c0 5 3.3 9.3 7.8 10.8.6.1.8-.2.8-.6v-2.2c-3.2.7-3.8-1.4-3.8-1.4-.5-1.3-1.2-1.7-1.2-1.7-1-.7.1-.7.1-.7 1.1.1 1.7 1.2 1.7 1.2 1 1.7 2.6 1.2 3.3.9.1-.7.4-1.2.7-1.5-2.5-.3-5.1-1.3-5.1-5.6 0-1.2.4-2.2 1.2-3-.1-.3-.5-1.4.1-3 0 0 .9-.3 3.1 1.2a10.8 10.8 0 0 1 5.7 0c2.2-1.5 3.1-1.2 3.1-1.2.6 1.6.2 2.7.1 3 .7.8 1.2 1.8 1.2 3 0 4.3-2.6 5.3-5.1 5.6.4.3.8 1 1 1.9v3c0 .3.2.7.8.6a11.5 11.5 0 0 0 7.8-10.8C23.4 5.8 18.3.7 12 .7z"
    />
  ),
  tag: (
    <>
      <path d="M20.6 13.2 13.2 20.6a2 2 0 0 1-2.8 0L3 13.2V3h10.2l7.4 7.4a2 2 0 0 1 0 2.8z" />
      <circle cx="7.8" cy="7.8" r="1.4" />
    </>
  ),
  message: <path d="M21 11.5a8.4 8.4 0 0 1-9 8.4 9.4 9.4 0 0 1-3.4-.6L3 21l1.7-5a8.2 8.2 0 0 1-.7-3.5 8.4 8.4 0 0 1 9-8.4 8.4 8.4 0 0 1 8 7.4z" />,
  alert: (
    <>
      <path d="M10.3 3.7 2.1 17.8A2 2 0 0 0 3.8 20.8h16.4a2 2 0 0 0 1.7-3L13.7 3.7a2 2 0 0 0-3.4 0z" />
      <path d="M12 9v4.5" />
      <path d="M12 17h.01" />
    </>
  ),
};

interface IconProps {
  name: IconName;
  size?: number;
  strokeWidth?: number;
  className?: string;
}

export function Icon({ name, size = 18, strokeWidth = 1.8, className }: IconProps) {
  return (
    <svg
      className={className}
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={strokeWidth}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      focusable="false"
    >
      {ICONS[name]}
    </svg>
  );
}
