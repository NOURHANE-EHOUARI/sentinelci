import { useQuery } from "@tanstack/react-query";
import { getMetrics } from "../api/client";
import { CATEGORIES, PRIORITIES } from "../api/finding";
import { openFindings, totalBy } from "../metrics";
import { CountUp } from "../motion";
import { Failure, Loading } from "./common";

/** Each priority's colour: its card's marker and its share of the bar, nothing else. */
const PRIORITY_COLOR: Record<string, string> & { unscored: string } = {
  P0: "#c0362c",
  P1: "#d9822b",
  P2: "#d9ad3c",
  P3: "#6b8aa6",
  P4: "#a8997e",
  unscored: "#d8ccb4",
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
      <div className="mb-8">
        <p className="mb-2 text-xs font-semibold uppercase tracking-[0.22em] text-sky-700">Security posture</p>
        <h1 className="mb-2 text-4xl font-semibold">
          <span className="ink-gradient">Overview</span>
        </h1>
        <p className="max-w-2xl text-sm text-slate-500">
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
      <ul className="stagger mb-6 grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-6" aria-label="Open findings by priority">
        {priorities.map((priority) => {
          const color = PRIORITY_COLOR[priority] ?? PRIORITY_COLOR.unscored;
          return (
            <li key={priority} className="panel lift glow-card relative overflow-hidden p-4"
              style={{ ["--glow" as string]: color }}>
              <span className="bar-grow absolute inset-x-0 top-0 h-1"
                style={{ background: `linear-gradient(90deg, transparent, ${color} 30%, ${color} 70%, transparent)` }}
                aria-hidden="true" />
              <div className="flex items-center gap-2 text-xs font-semibold tracking-wide" style={{ color }}>
                <span className="h-2 w-2 rounded-full" style={{ background: color, boxShadow: `0 0 8px ${color}` }}
                  aria-hidden="true" />
                {priority}
              </div>
              <div className="mt-3 font-mono text-4xl font-semibold tabular-nums text-slate-900"
                data-testid={`priority-${priority}`}>
                <CountUp value={byPriority.get(priority) ?? 0} />
              </div>
              <div className="mt-1 text-xs text-slate-500">{PRIORITY_NOTE[priority]}</div>
            </li>
          );
        })}
      </ul>
      <div className="grid gap-6 lg:grid-cols-2">
        <div className="panel lift p-6">
          <div className="mb-5 flex items-baseline justify-between">
            <h2 className="font-semibold text-slate-900">By priority</h2>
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
                  className="h-full border-r border-slate-50 last:border-r-0" />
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
            <h2 className="font-semibold text-slate-900">By category</h2>
            <span className="text-sm text-slate-500">scanner family</span>
          </div>
          <ul className="stagger space-y-3">
            {categories.map((row) => (
              <li key={row.category} className="grid grid-cols-[6.5rem_1fr_3rem] items-center gap-3 text-sm">
                <span className="text-xs font-medium tracking-wide text-slate-500">{row.category}</span>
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
