// Icons from the approved mockup (Lucide-style strokes).
import type { ReactElement } from "react";

const S = (children: ReactElement | ReactElement[], label?: string) => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2} strokeLinecap="round" strokeLinejoin="round"
    aria-hidden={label ? undefined : true} aria-label={label} role={label ? "img" : undefined}>
    {children}
  </svg>
);

export const Icon = {
  logo: () => (
    <svg viewBox="0 0 24 24" fill="none" stroke="#2f6fd6" strokeWidth={2} strokeLinecap="round" strokeLinejoin="round" aria-hidden>
      <path d="M4 5l8 15 8-15" /><path d="M9 5l3 6 3-6" />
    </svg>
  ),
  home: () => S([<path key="a" d="M12 3v12" />, <path key="b" d="m7 10 5 5 5-5" />, <path key="c" d="M5 21h14" />]),
  hist: () => S([<path key="a" d="M3 12a9 9 0 1 0 3-6.7L3 8" />, <path key="b" d="M3 3v5h5" />, <path key="c" d="M12 7v5l3 2" />]),
  gear: () => S([<circle key="a" cx="12" cy="12" r="3" />, <path key="b" d="M12 2v3M12 19v3M4.2 4.2l2.1 2.1M17.7 17.7l2.1 2.1M2 12h3M19 12h3M4.2 19.8l2.1-2.1M17.7 6.3l2.1-2.1" />]),
  dangerous: () => S([<path key="a" d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />, <path key="b" d="m9.5 9.5 5 5m0-5-5 5" />]),
  suspicious: () => S([<path key="a" d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z" />, <path key="b" d="M12 9v4" />, <path key="c" d="M12 17h.01" />]),
  inconclusive: () => S([<circle key="a" cx="12" cy="12" r="10" />, <path key="b" d="M9.1 9a3 3 0 0 1 5.8 1c0 2-3 3-3 3" />, <path key="c" d="M12 17h.01" />]),
  nothing_found: () => S([<circle key="a" cx="11" cy="11" r="7" />, <path key="b" d="m21 21-4.3-4.3" />, <path key="c" d="m8.5 11 2 2 3.5-3.5" />]),
  error: () => S([<circle key="a" cx="12" cy="12" r="10" />, <path key="b" d="M12 8v4" />, <path key="c" d="M12 16h.01" />]),
  back: () => S(<path d="m15 18-6-6 6-6" />),
  minimize: () => S(<path d="M6 12h12" />),
  maximize: () => S(<rect x="6" y="6" width="12" height="12" rx="2" />),
  close: () => S([<path key="a" d="M7 7l10 10" />, <path key="b" d="M17 7 7 17" />]),
  key: () => S([<circle key="a" cx="7.5" cy="15.5" r="5.5" />, <path key="b" d="m21 2-9.6 9.6" />, <path key="c" d="m15.5 7.5 3 3L22 7l-3-3" />]),
};
