import { useQuery } from "@tanstack/react-query";
import { Bar, BarChart, Cell, Pie, PieChart, Tooltip, XAxis, YAxis } from "recharts";
import { getMetrics } from "../api/client";
import { CATEGORIES, PRIORITIES } from "../api/finding";
import { openFindings, totalBy } from "../metrics";
import { Failure, Loading } from "./common";

/** Each priority's colour, used by its card, its slice of the ring and nothing else. */
const PRIORITY_COLOR: Record<string, string> & { unscored: string } = {
  P0: "#ff4d6d",
  P1: "#ff9f43",
  P2: "#fbbf24",
  P3: "#38bdf8",
  P4: "#8b9cc0",
  unscored: "#4b5a7a",
};

const PRIORITY_NOTE: Record<string, string> = {
  P0: "blocks a release unless waived",
  P1: "warns (blocks in strict)",
  P2: "reported",
  P3: "reported",
  P4: "informational",
  unscored: "no risk score",
};

const TOOLTIP = {
  contentStyle: {
    background: "#0f1830",
    border: "1px solid #34456a",
    borderRadius: 10,
    color: "#eef3fb",
    fontSize: 12,
  },
  itemStyle: { color: "#eef3fb" },
  labelStyle: { color: "#8796b3" },
  cursor: { fill: "rgb(34 211 238 / 0.08)" },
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
        <p className="mb-2 text-xs font-semibold uppercase tracking-[0.2em] text-cyan-400">Security posture</p>
        <h1 className="mb-2 text-4xl font-bold">
          <span className="glow-text">Overview</span>
        </h1>
        <p className="max-w-2xl text-sm text-slate-600">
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
  const ring = priorities
    .map((priority) => ({ priority, findings: byPriority.get(priority) ?? 0 }))
    .filter((slice) => slice.findings > 0);
  const chart = CATEGORIES.map((category) => ({ category, findings: byCategory.get(category) ?? 0 }));
  return (
    <>
      <ul className="mb-8 grid grid-cols-2 gap-4 sm:grid-cols-3 xl:grid-cols-6" aria-label="Open findings by priority">
        {priorities.map((priority) => {
          const color = PRIORITY_COLOR[priority] ?? PRIORITY_COLOR.unscored;
          const value = byPriority.get(priority) ?? 0;
          return (
            <li
              key={priority}
              className="panel relative overflow-hidden p-4"
              style={{ boxShadow: `0 0 0 1px ${color}33, 0 18px 40px -26px ${color}` }}
            >
              <span
                className="absolute inset-x-0 top-0 h-0.5"
                style={{ background: `linear-gradient(90deg, transparent, ${color}, transparent)` }}
                aria-hidden="true"
              />
              <div className="flex items-center gap-2 text-xs font-semibold tracking-wide" style={{ color }}>
                <span className="h-2 w-2 rounded-full" style={{ background: color, boxShadow: `0 0 10px ${color}` }} />
                {priority}
              </div>
              <div className="mt-2 text-4xl font-bold tabular-nums text-slate-900" data-testid={`priority-${priority}`}>
                {value}
              </div>
              <div className="mt-1 text-[0.7rem] text-slate-500">{PRIORITY_NOTE[priority]}</div>
            </li>
          );
        })}
      </ul>
      <div className="grid gap-6 lg:grid-cols-[minmax(0,2fr)_minmax(0,3fr)]">
        <div className="panel p-6">
          <h2 className="mb-1 font-semibold text-slate-900">By priority</h2>
          <p className="mb-4 text-xs text-slate-500">What the risk model scored, out of {total} open findings.</p>
          <div className="relative mx-auto h-[240px] w-[240px]">
            <PieChart width={240} height={240}>
              <Pie
                data={ring}
                dataKey="findings"
                nameKey="priority"
                innerRadius={78}
                outerRadius={108}
                paddingAngle={2}
                stroke="none"
                isAnimationActive={false}
              >
                {ring.map((slice) => (
                  <Cell key={slice.priority} fill={PRIORITY_COLOR[slice.priority] ?? PRIORITY_COLOR.unscored} />
                ))}
              </Pie>
              <Tooltip {...TOOLTIP} />
            </PieChart>
            <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
              <span className="text-4xl font-bold tabular-nums text-slate-900">{total}</span>
              <span className="text-xs uppercase tracking-widest text-slate-500">open</span>
            </div>
          </div>
        </div>
        <div className="panel p-6">
          <h2 className="mb-1 font-semibold text-slate-900">By category</h2>
          <p className="mb-4 text-xs text-slate-500">Which scanner family found them.</p>
          <div className="overflow-x-auto">
            <BarChart width={640} height={260} data={chart} margin={{ top: 8, right: 8, bottom: 0, left: -12 }}>
              <defs>
                <linearGradient id="bar" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0" stopColor="#22d3ee" />
                  <stop offset="1" stopColor="#8b5cf6" />
                </linearGradient>
              </defs>
              <XAxis dataKey="category" tick={{ fill: "#8796b3", fontSize: 11 }} axisLine={{ stroke: "#1f2c4a" }} tickLine={false} />
              <YAxis allowDecimals={false} tick={{ fill: "#8796b3", fontSize: 11 }} axisLine={false} tickLine={false} />
              <Tooltip {...TOOLTIP} />
              <Bar dataKey="findings" fill="url(#bar)" radius={[6, 6, 0, 0]} maxBarSize={56} />
            </BarChart>
          </div>
        </div>
      </div>
    </>
  );
}
