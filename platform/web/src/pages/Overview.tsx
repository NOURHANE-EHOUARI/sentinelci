import { useQuery } from "@tanstack/react-query";
import { getMetrics } from "../api/client";
import { CATEGORIES, PRIORITIES } from "../api/finding";
import { openFindings, totalBy } from "../metrics";
import { CountUp } from "../motion";
import { Failure, Loading } from "./common";

/** Each priority's colour: its card's dot and glow, and its share of the bar. Labels stay in the text colour,
 * so their contrast does not depend on the hue. */
const PRIORITY_COLOR: Record<string, string> & { unscored: string } = {
  P0: "#ef4444",
  P1: "#f97316",
  P2: "#eab308",
  P3: "#4c8dff",
  P4: "#94a3b8",
  unscored: "#475569",
};

/** What the gate does with each priority (SPEC 6.3): SC-002 blocks a P0 without a valid waiver, in any
 * context; SC-006 warns on a P1. The others are reported, not gated. */
const PRIORITY_NOTE: Record<string, string> = {
  P0: "blocks unless waived (SC-002)",
  P1: "warns (SC-006)",
  P2: "reported",
  P3: "reported",
  P4: "reported",
  unscored: "no risk score",
};

/** Open findings of the default branch's latest release runs (GET /metrics, `sentinel_findings_open`). */
export function OverviewPage() {
  const metrics = useQuery({ queryKey: ["metrics"], queryFn: getMetrics });
  if (metrics.isPending) return <Loading />;
  if (metrics.isError) return <Failure error={metrics.error} />;
  const samples = openFindings(metrics.data);
  return (
    <section>
      <div className="mx-auto mb-10 max-w-3xl pt-4 text-center">
        <p className="eyebrow mb-4">Security posture · default branch</p>
        <h1 className="mb-4 text-5xl font-bold leading-[1.08]">Overview</h1>
        <p className="text-base text-slate-700">
          Open findings of each repository's latest release run of its default branch.
        </p>
      </div>
      {samples === null ? (
        <p className="panel p-6 text-sm text-slate-700">
          No data yet: no release run of the default branch has been recorded.
        </p>
      ) : (
        <Counts samples={samples} />
      )}
    </section>
  );
}

function Counts({ samples }: { samples: NonNullable<ReturnType<typeof openFindings>> }) {
  const byPriority = totalBy(samples, "priority");
  const byCategory = totalBy(samples, "category");
  const priorities = [...PRIORITIES, "unscored"];
  const total = priorities.reduce((sum, p) => sum + (byPriority.get(p) ?? 0), 0);
  const categories = CATEGORIES.map((category) => ({ category, findings: byCategory.get(category) ?? 0 }));
  const widest = Math.max(1, ...categories.map((row) => row.findings));
  return (
    <>
      <div className="frame mb-8">
        <div className="tray">
          <div className="mb-4 flex items-center gap-3 rounded-lg bg-white px-4 py-3 text-sm ring-1 ring-slate-200">
            <span className="rounded-full px-2.5 py-0.5 font-mono text-xs text-sky-700 ring-1 ring-sky-400/60">gate:</span>
            <span className="text-slate-800">
              <span className="font-mono font-semibold tabular-nums text-slate-900"><CountUp value={total} /></span> open
              findings, ranked by risk = 100 × S × E × X × R
            </span>
          </div>
          <ul className="stagger grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-6" aria-label="Open findings by priority">
            {priorities.map((priority, index) => {
              const color = PRIORITY_COLOR[priority] ?? PRIORITY_COLOR.unscored;
              return (
                <li key={priority} className={`step p-4 ${index < priorities.length - 1 ? "step-link" : ""}`}
                  style={{ ["--glow" as string]: color }}>
                  <div className="flex items-center justify-between font-mono text-xs text-slate-500">
                    <span>{index + 1}.</span>
                    <span className="h-2.5 w-2.5 rounded-full" style={{ background: color, boxShadow: `0 0 10px ${color}` }}
                      aria-hidden="true" />
                  </div>
                  <div className="mt-2 font-mono text-sm font-medium text-slate-800">{priority}</div>
                  <div className="mt-1 font-mono text-4xl font-semibold tabular-nums text-slate-900"
                    data-testid={`priority-${priority}`}>
                    <CountUp value={byPriority.get(priority) ?? 0} />
                  </div>
                  <div className="mt-1 font-mono text-[0.7rem] text-slate-500">{PRIORITY_NOTE[priority]}</div>
                </li>
              );
            })}
          </ul>
        </div>
      </div>
      <div className="grid items-start gap-6 lg:grid-cols-2">
        <div className="panel lift p-6">
          <div className="mb-5 flex items-baseline justify-between">
            <h2 className="text-lg">By priority</h2>
            <span className="text-sm text-slate-500">
              <span className="font-mono font-semibold tabular-nums text-slate-900"><CountUp value={total} /></span> open
            </span>
          </div>
          <div className="bar-grow sunken flex h-4 overflow-hidden rounded-full bg-slate-100" aria-hidden="true">
            {priorities.map((priority) => {
              const value = byPriority.get(priority) ?? 0;
              return value > 0 ? (
                <span key={priority} title={`${priority}: ${value}`}
                  style={{ width: `${(100 * value) / total}%`, background: PRIORITY_COLOR[priority] }}
                  className="h-full border-r-2 border-[#121a2b] last:border-r-0" />
              ) : null;
            })}
          </div>
          <dl className="stagger mt-5 grid grid-cols-3 gap-x-4 gap-y-3 text-sm">
            {priorities.map((priority) => {
              const value = byPriority.get(priority) ?? 0;
              return (
                <div key={priority} className="flex items-center justify-between gap-2 border-b border-slate-200 pb-2">
                  <dt className="flex items-center gap-2 text-slate-500">
                    <span className="h-2 w-2 rounded-sm" style={{ background: PRIORITY_COLOR[priority] }} aria-hidden="true" />
                    {priority}
                  </dt>
                  <dd className="font-mono tabular-nums text-slate-800">
                    {total > 0 ? `${Math.round((100 * value) / total)}%` : "—"}
                  </dd>
                </div>
              );
            })}
          </dl>
        </div>
        <div className="panel lift p-6">
          <div className="mb-5 flex items-baseline justify-between">
            <h2 className="text-lg">By category</h2>
            <span className="eyebrow">scanner family</span>
          </div>
          <ul className="stagger space-y-3">
            {categories.map((row) => (
              <li key={row.category} className="grid grid-cols-[6.5rem_1fr_3rem] items-center gap-3 text-sm">
                <span className="font-mono text-xs text-slate-500">{row.category}</span>
                <span className="sunken h-2.5 overflow-hidden rounded-full bg-slate-100">
                  <span className="bar-grow ink-bar block h-full rounded-full"
                    style={{ width: row.findings > 0 ? `max(2px, ${(100 * row.findings) / widest}%)` : "0" }} />
                </span>
                <span className="text-right font-mono tabular-nums text-slate-800"><CountUp value={row.findings} /></span>
              </li>
            ))}
          </ul>
        </div>
      </div>
    </>
  );
}
