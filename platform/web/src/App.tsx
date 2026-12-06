import { lazy, Suspense, useEffect, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { NavLink, Route, Routes, useLocation } from "react-router";
import { Loading } from "./pages/common";

// Each page is its own chunk.
const OverviewPage = lazy(() => import("./pages/Overview").then((m) => ({ default: m.OverviewPage })));
const FindingsPage = lazy(() => import("./pages/Findings").then((m) => ({ default: m.FindingsPage })));
const FindingDetailPage = lazy(() => import("./pages/FindingDetail").then((m) => ({ default: m.FindingDetailPage })));
const GroupsPage = lazy(() => import("./pages/Groups").then((m) => ({ default: m.GroupsPage })));
const RemediationsPage = lazy(() => import("./pages/Remediations").then((m) => ({ default: m.RemediationsPage })));
const RemediationDetailPage = lazy(() => import("./pages/RemediationDetail").then((m) => ({ default: m.RemediationDetailPage })));
const SupplyChainPage = lazy(() => import("./pages/SupplyChain").then((m) => ({ default: m.SupplyChainPage })));
const ReleasesPage = lazy(() => import("./pages/Releases").then((m) => ({ default: m.ReleasesPage })));
const ReleaseDetailPage = lazy(() => import("./pages/ReleaseDetail").then((m) => ({ default: m.ReleaseDetailPage })));
const RunsPage = lazy(() => import("./pages/Runs").then((m) => ({ default: m.RunsPage })));
const RunDetailPage = lazy(() => import("./pages/RunDetail").then((m) => ({ default: m.RunDetailPage })));
const PoliciesPage = lazy(() => import("./pages/Policies").then((m) => ({ default: m.PoliciesPage })));

// Stroke icons (24 x 24, currentColor), drawn here: no icon font or package to fetch.
const ICONS: Record<string, ReactNode> = {
  overview: <path d="M4 13h6V4H4zM14 20h6v-9h-6zM4 20h6v-3H4zM14 7h6V4h-6z" />,
  findings: <path d="M11 4a7 7 0 1 0 4.95 11.95L20 20M11 8v4m0 3h.01" />,
  releases: <path d="M12 3 4 7v10l8 4 8-4V7zM4 7l8 4 8-4M12 11v10" />,
  supply: <path d="M6 4h12M6 20h12M8 4v4a4 4 0 0 0 8 0V4M8 20v-4a4 4 0 0 1 8 0v4" />,
  remediation: <path d="M14.7 6.3a4 4 0 0 0-5.4 5.4L4 17l3 3 5.3-5.3a4 4 0 0 0 5.4-5.4l-2.5 2.5-2.5-.5-.5-2.5z" />,
  runs: <path d="M4 6h10M4 12h16M4 18h7M17 4l3 2-3 2" />,
  policies: <path d="M12 3 5 6v5c0 4.5 3 8.3 7 10 4-1.7 7-5.5 7-10V6zM9 12l2 2 4-4" />,
};

const NAV: { to: string; label: string; icon: string; end?: boolean }[] = [
  { to: "/", label: "Overview", icon: "overview", end: true },
  { to: "/findings", label: "Findings", icon: "findings" },
  { to: "/releases", label: "Releases", icon: "releases" },
  { to: "/supply-chain", label: "Supply chain", icon: "supply" },
  { to: "/remediations", label: "Remediation", icon: "remediation" },
  { to: "/runs", label: "Runs", icon: "runs" },
  { to: "/policies", label: "Policies & waivers", icon: "policies" },
];

const link = ({ isActive }: { isActive: boolean }) =>
  `flex items-center gap-2 whitespace-nowrap rounded-md px-3 py-2 text-sm font-medium transition-colors ${
    isActive ? "text-slate-900" : "text-slate-500 hover:bg-slate-100 hover:text-slate-900"
  }`;

/** One underline under the active tab, which slides to the next tab rather than jumping. */
function useIndicator(pathname: string) {
  const nav = useRef<HTMLElement>(null);
  const [box, setBox] = useState<{ left: number; width: number } | null>(null);
  useLayoutEffect(() => {
    const place = () => {
      const active = nav.current?.querySelector<HTMLElement>('[aria-current="page"]');
      setBox(active ? { left: active.offsetLeft + 12, width: active.offsetWidth - 24 } : null);
    };
    place();
    window.addEventListener("resize", place);
    return () => window.removeEventListener("resize", place);
  }, [pathname]);
  return { nav, box };
}

/** Whether the page has scrolled: the header then lifts off it with a soft shadow. */
function useScrolled() {
  const [scrolled, setScrolled] = useState(false);
  useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > 4);
    onScroll();
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => window.removeEventListener("scroll", onScroll);
  }, []);
  return scrolled;
}

function Icon({ name }: { name: string }) {
  return (
    <svg
      viewBox="0 0 24 24"
      className="h-4 w-4 shrink-0"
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

/** The mark: a shield with a check, SentinelCI's "verified before it ships". */
function Mark() {
  return (
    <svg viewBox="0 0 32 32" className="mark h-7 w-7" aria-hidden="true">
      <path d="M16 2.5 5 7v7.5c0 6.6 4.6 11.7 11 14 6.4-2.3 11-7.4 11-14V7z" fill="#9e2a2b" />
      <path className="mark-check" pathLength={1} d="m11 16 3.6 3.6L21.5 12.5" fill="none" stroke="#fffcf6" strokeWidth="2.6" strokeLinecap="round"
        strokeLinejoin="round" />
    </svg>
  );
}

export function App() {
  const { pathname } = useLocation();
  const { nav, box } = useIndicator(pathname);
  const scrolled = useScrolled();
  return (
    <div className="min-h-screen">
      <header className={`sticky top-0 z-20 border-b border-slate-200 bg-slate-50/85 backdrop-blur transition-shadow
        duration-300 ${scrolled ? "shadow-[0_10px_30px_-14px_rgb(60_40_20/0.45)]" : "shadow-[0_1px_0_rgb(255_255_255/0.7)_inset]"}`}>
        <div className="mx-auto flex max-w-7xl items-center gap-4 px-6 py-3">
          <span className="flex shrink-0 items-center gap-2.5">
            <Mark />
            <span className="leading-tight">
              <span className="block text-[0.95rem] font-semibold tracking-tight text-slate-900">SentinelCI</span>
              <span className="block text-[0.68rem] text-slate-500">Supply-chain gate</span>
            </span>
          </span>
          <nav ref={nav} className="relative -my-3 flex flex-1 items-center gap-1 overflow-x-auto py-3" aria-label="Main">
            {NAV.map((item) => (
              <NavLink key={item.to} to={item.to} end={item.end ?? false} className={link}>
                <Icon name={item.icon} />
                {item.label}
              </NavLink>
            ))}
            {box && (
              <span className="nav-indicator absolute bottom-0 h-0.5 rounded-full bg-accent" aria-hidden="true"
                style={{ transform: `translateX(${box.left}px)`, width: box.width }} />
            )}
          </nav>
          <span
            className="hidden shrink-0 items-center gap-2 rounded-md border border-slate-200 px-2.5 py-1 text-xs text-slate-500 xl:inline-flex"
            title="Every verdict comes from the Rego policies; AI output is shown as advice only."
          >
            <span className="h-1.5 w-1.5 rounded-full bg-emerald-700" aria-hidden="true" />
            Deterministic gate · AI advises
          </span>
        </div>
      </header>
      <main className="mx-auto max-w-7xl px-6 py-8">
        <Suspense fallback={<Loading />}>
          <div key={pathname} className="page-enter">
          <Routes>
            <Route path="/" element={<OverviewPage />} />
            <Route path="/findings" element={<FindingsPage />} />
            <Route path="/findings/:findingId" element={<FindingDetailPage />} />
            <Route path="/runs/:runId/groups" element={<GroupsPage />} />
            <Route path="/releases" element={<ReleasesPage />} />
            <Route path="/releases/:imageDigest" element={<ReleaseDetailPage />} />
            <Route path="/supply-chain" element={<SupplyChainPage />} />
            <Route path="/remediations" element={<RemediationsPage />} />
            <Route path="/remediations/:proposalId" element={<RemediationDetailPage />} />
            <Route path="/runs" element={<RunsPage />} />
            <Route path="/runs/:runId" element={<RunDetailPage />} />
            <Route path="/policies" element={<PoliciesPage />} />
            <Route path="*" element={<p>No such page.</p>} />
          </Routes>
          </div>
        </Suspense>
      </main>
      <footer className="mx-auto max-w-7xl border-t border-slate-200 px-6 py-6 text-xs text-slate-400">
        SentinelCI · every decision records the digests of its inputs and can be replayed · AI output never changes a
        verdict
      </footer>
    </div>
  );
}
