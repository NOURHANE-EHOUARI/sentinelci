import { ApiError } from "../api/client";
import { asVerdict } from "../api/decision";

// Pills: a tinted fill, a darker label and a hairline ring of the same hue.
const RED = "bg-red-100 text-red-700 ring-1 ring-inset ring-red-600/40";
const RED_SOLID = "bg-gradient-to-b from-red-600 to-red-700 text-[#fff] shadow-[0_2px_10px_-2px_rgb(210_59_46/0.65)]";
const AMBER = "bg-amber-100 text-amber-700 ring-1 ring-inset ring-amber-400/40";
const GREEN = "bg-emerald-100 text-emerald-700 ring-1 ring-inset ring-emerald-700/40";
// LOW is indigo, not sky: sky is the accent (links), and a red-tinted LOW would read as danger.
const SKY = "bg-indigo-50 text-indigo-700 ring-1 ring-inset ring-indigo-200";
const MUTED = "bg-slate-100 text-slate-600 ring-1 ring-inset ring-slate-300";

const SEVERITY_STYLE: Record<string, string> = {
  CRITICAL: RED_SOLID,
  HIGH: RED,
  MEDIUM: AMBER,
  LOW: SKY,
  INFO: MUTED,
};

export function Badge({ value }: { value: string | null }) {
  const style = (value && SEVERITY_STYLE[value]) ?? MUTED;
  return <span className={`pill ${style}`}>{value ?? "—"}</span>;
}

export function Failure({ error }: { error: unknown }) {
  const reason = error instanceof ApiError ? `The API answered ${error.status}.` : "The API could not be reached.";
  return (
    <p role="alert" className="rounded-xl border border-red-200 bg-red-50 p-4 text-sm text-red-800">
      {reason}
    </p>
  );
}

export function Loading() {
  return (
    <p className="flex items-center gap-2 text-sm text-slate-500">
      <span className="h-3 w-3 animate-spin rounded-full border-2 border-accent border-t-transparent" aria-hidden="true" />
      Loading…
    </p>
  );
}

const VERDICT_STYLE: Record<string, string> = {
  PASS: GREEN,
  WARN: AMBER,
  BLOCK: RED_SOLID,
};

/** The gate's verdict on a release. */
export function Verdict({ value }: { value: string }) {
  const style = VERDICT_STYLE[value] ?? MUTED;
  return <span className={`pill ${style}`}>{value}</span>;
}

/** What `sentinel verify` found on the release laptop: trusted, not trusted, or nothing signed (a BLOCK). */
/** What verify found. Unknown (null) is never trusted: for a BLOCK nothing was signed; otherwise nobody sent a
 * verification, which does not mean the image was not signed (review of #86). */
export function Trust({ trusted, verdict }: { trusted: boolean | null; verdict?: string }) {
  if (trusted === null) {
    return <span className="text-xs text-slate-500">{verdict === "BLOCK" ? "not signed" : "not verified"}</span>;
  }
  return trusted ? (
    <span className="text-xs font-medium text-emerald-700">✓ trusted</span>
  ) : (
    <span className="text-xs font-medium text-red-700">✗ not trusted</span>
  );
}

/** A sha256 digest, shortened for a table; the full value stays in the title. */
export function Digest({ value }: { value: string }) {
  const short = value.startsWith("sha256:") ? `${value.slice(0, 19)}…` : value;
  return (
    <span className="font-mono text-xs" title={value}>
      {short}
    </span>
  );
}

export function utc(value: string | null): string {
  if (value === null) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "—" : `${date.toISOString().slice(0, 16).replace("T", " ")} UTC`;
}

const OUTCOME_STYLE: Record<string, string> = {
  VERIFIED: GREEN,
  REJECTED: AMBER,
  FAILED: RED,
};

/** The outcome of a remediation attempt. */
export function Outcome({ value }: { value: string }) {
  const style = OUTCOME_STYLE[value] ?? MUTED;
  return <span className={`pill ${style}`}>{value}</span>;
}

/** The gate's verdict. A run without a decision, or a value that is not a verdict, reads "No decision":
 * never a PASS by default. */
export function VerdictBadge({ value }: { value: unknown }) {
  const verdict = asVerdict(value);
  if (verdict === null) {
    return <span className="pill border border-dashed border-slate-300 text-slate-600">No decision</span>;
  }
  return <span className={`pill ${VERDICT_STYLE[verdict]}`}>{verdict}</span>;
}
