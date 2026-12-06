import { lazy, Suspense, type ReactNode } from "react";
import { NavLink, Route, Routes } from "react-router";
import { Loading } from "./pages/common";

// Each page is its own chunk: the charts (Recharts) load only with the Overview.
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
  `group flex items-center gap-2 whitespace-nowrap rounded-lg px-3 py-2 text-sm font-medium transition ${
    isActive
      ? "bg-gradient-to-r from-cyan-400/20 to-violet-500/20 text-slate-900 shadow-[inset_0_0_0_1px_rgb(34_211_238/0.35)]"
      : "text-slate-500 hover:bg-slate-100 hover:text-slate-900"
  }`;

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

/** The shield mark: a gradient shield with a check, SentinelCI's "verified before it ships". */
function Mark() {
  return (
    <svg viewBox="0 0 32 32" className="h-8 w-8" aria-hidden="true">
      <defs>
        <linearGradient id="mark" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#22d3ee" />
          <stop offset="1" stopColor="#8b5cf6" />
        </linearGradient>
      </defs>
      <path d="M16 2 4 7v8c0 7 5 12.5 12 15 7-2.5 12-8 12-15V7z" fill="url(#mark)" opacity="0.95" />
      <path d="m10.5 16 4 4 7-8" fill="none" stroke="#040712" strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

export function App() {
  return (
    <div className="min-h-screen">
      <header className="sticky top-0 z-20 border-b border-slate-200/80 bg-slate-50/70 backdrop-blur-xl">
        <div className="mx-auto flex max-w-7xl items-center gap-4 px-6 py-3">
          <span className="flex shrink-0 items-center gap-2.5">
            <Mark />
            <span className="leading-tight">
              <span className="block text-base font-bold tracking-tight text-slate-900">SentinelCI</span>
              <span className="block text-[0.65rem] font-medium uppercase tracking-[0.18em] text-slate-500">
                Supply-chain gate
              </span>
            </span>
          </span>
          <nav className="flex flex-1 items-center gap-1 overflow-x-auto" aria-label="Main">
            {NAV.map((item) => (
              <NavLink key={item.to} to={item.to} end={item.end ?? false} className={link}>
                <Icon name={item.icon} />
                {item.label}
              </NavLink>
            ))}
          </nav>
          <span
            className="pill hidden shrink-0 bg-emerald-100 text-emerald-700 shadow-[inset_0_0_0_1px_rgb(52_227_164/0.3)] 2xl:inline-flex"
            title="Every verdict comes from the Rego policies; AI output is shown as advice only."
          >
            <span className="h-1.5 w-1.5 rounded-full bg-emerald-700" aria-hidden="true" />
            Deterministic gate · AI advises
          </span>
        </div>
      </header>
      <main className="mx-auto max-w-7xl px-6 py-8">
        <Suspense fallback={<Loading />}>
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
        </Suspense>
      </main>
      <footer className="mx-auto max-w-7xl px-6 pb-8 text-xs text-slate-400">
        SentinelCI · every decision records the digests of its inputs and can be replayed · AI output never changes a verdict
      </footer>
    </div>
  );
}
