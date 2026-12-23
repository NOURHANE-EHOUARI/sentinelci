import type { ReactNode } from "react";

// Stroke icons (24 x 24, currentColor), drawn here: no icon font or package to fetch.
export const ICONS: Record<string, ReactNode> = {
  overview: <path d="M4 13h6V4H4zM14 20h6v-9h-6zM4 20h6v-3H4zM14 7h6V4h-6z" />,
  findings: <path d="M11 4a7 7 0 1 0 4.95 11.95L20 20M11 8v4m0 3h.01" />,
  releases: <path d="M12 3 4 7v10l8 4 8-4V7zM4 7l8 4 8-4M12 11v10" />,
  supply: <path d="M6 4h12M6 20h12M8 4v4a4 4 0 0 0 8 0V4M8 20v-4a4 4 0 0 1 8 0v4" />,
  remediation: <path d="M14.7 6.3a4 4 0 0 0-5.4 5.4L4 17l3 3 5.3-5.3a4 4 0 0 0 5.4-5.4l-2.5 2.5-2.5-.5-.5-2.5z" />,
  runs: <path d="M4 6h10M4 12h16M4 18h7M17 4l3 2-3 2" />,
  policies: <path d="M12 3 5 6v5c0 4.5 3 8.3 7 10 4-1.7 7-5.5 7-10V6zM9 12l2 2 4-4" />,
  integrity: <path d="M7 11V8a5 5 0 0 1 10 0v3M6 11h12v9H6zM12 15v2" />,
  normalize: <path d="M4 7h16M4 12h11M4 17h6" />,
  score: <path d="M4 19h16M6 15l4-5 3 3 5-7" />,
  sign: <path d="M4 20h16M8 16l9-9 2 2-9 9H8zM14 8l2 2" />,
  arrow: <path d="M5 12h14M13 6l6 6-6 6" />,
};

/** A stroke icon from ICONS, in the current colour. */
export function Icon({ name, className = "h-4 w-4 shrink-0" }: { name: string; className?: string }) {
  return (
    <svg
      viewBox="0 0 24 24"
      className={className}
      fill="none"
      stroke="currentColor"
      strokeWidth={1.8}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      {ICONS[name]}
    </svg>
  );
}
