import { lazy, Suspense, useEffect, useLayoutEffect, useRef, useState } from "react";
import { Link, NavLink, Route, Routes, useLocation } from "react-router";
import { Icon } from "./icons";
import { Loading } from "./pages/common";

// Each page is its own chunk.
const HomePage = lazy(() => import("./pages/Home").then((m) => ({ default: m.HomePage })));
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

const NAV: { to: string; label: string; icon: string; end?: boolean }[] = [
  { to: "/overview", label: "Overview", icon: "overview" },
  { to: "/findings", label: "Findings", icon: "findings" },
  { to: "/releases", label: "Releases", icon: "releases" },
  { to: "/supply-chain", label: "Supply chain", icon: "supply" },
  { to: "/remediations", label: "Remediation", icon: "remediation" },
  { to: "/runs", label: "Runs", icon: "runs" },
  { to: "/policies", label: "Policies & waivers", icon: "policies" },
];

const link = ({ isActive }: { isActive: boolean }) =>
  `topbar-link flex items-center gap-2 whitespace-nowrap rounded-md px-3 py-2 text-sm transition-colors ${
    isActive ? "font-semibold" : "font-medium"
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

/** The mark: a shield with a check, SentinelCI's "verified before it ships". */
function Mark() {
  return (
    <svg viewBox="0 0 32 32" className="mark h-7 w-7" aria-hidden="true">
      <path d="M16 2.5 5 7v7.5c0 6.6 4.6 11.7 11 14 6.4-2.3 11-7.4 11-14V7z" fill="#0a1120" />
      <path className="mark-check" pathLength={1} d="m11 16 3.6 3.6L21.5 12.5" fill="none" stroke="#4c8dff" strokeWidth="2.6" strokeLinecap="round"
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
      <header className={`topbar sticky top-0 z-20 transition-shadow duration-300
        ${scrolled ? "shadow-[0_10px_30px_-12px_rgb(0_0_0/0.6)]" : ""}`}>
        <div className="mx-auto flex max-w-7xl items-center gap-4 px-6 py-3">
          <Link to="/" className="flex shrink-0 items-center gap-2.5" aria-label="SentinelCI home">
            <Mark />
            <span className="leading-tight">
              <span className="block text-[1.05rem] font-bold tracking-tight">SentinelCI</span>
              <span className="block font-mono text-[0.62rem] uppercase tracking-[0.08em] text-[#6b7385]">Supply-chain gate</span>
            </span>
          </Link>
          <nav ref={nav} className="relative -my-3 flex flex-1 items-center gap-1 overflow-x-auto py-3" aria-label="Main">
            {NAV.map((item) => (
              <NavLink key={item.to} to={item.to} end={item.end ?? false} className={link}>
                <Icon name={item.icon} />
                {item.label}
              </NavLink>
            ))}
            {box && (
              <span className="nav-indicator absolute bottom-0 h-[3px] rounded-full bg-accent" aria-hidden="true"
                style={{ transform: `translateX(${box.left}px)`, width: box.width }} />
            )}
          </nav>
          <span
            className="btn-blue hidden shrink-0 items-center gap-2 px-3.5 py-2 text-xs 2xl:inline-flex"
            title="Every verdict comes from the Rego policies; AI output is shown as advice only."
          >
            Deterministic gate · AI advises
          </span>
        </div>
      </header>
      <main className={pathname === "/" ? "" : "mx-auto max-w-7xl px-6 py-10"}>
        <Suspense fallback={<Loading />}>
          <div key={pathname} className="page-enter">
          <Routes>
            <Route path="/" element={<HomePage />} />
            <Route path="/overview" element={<OverviewPage />} />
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
      <footer className="mx-auto max-w-7xl border-t border-slate-200 px-6 py-6 font-mono text-[0.68rem] text-slate-500">
        SentinelCI · every decision records the digests of its inputs and can be replayed · AI output never changes a
        verdict
      </footer>
    </div>
  );
}
