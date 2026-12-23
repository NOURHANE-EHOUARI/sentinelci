import { useQuery } from "@tanstack/react-query";
import { Fragment, useEffect, useRef, useState, type CSSProperties, type MouseEvent } from "react";
import { Link } from "react-router";
import { getMetrics } from "../api/client";
import { Icon } from "../icons";
import { openFindings, totalBy } from "../metrics";
import { CountUp, motionAllowed } from "../motion";

/* The home page: what the gate does, shown as the path a change takes, then the live numbers and the way in
 * to every page. The path is an illustration of the documented behaviour (SPEC 5 and 6: steps 0 to 5, rules
 * SC-002 and SC-010), not a record of a run; the numbers come from GET /metrics. */

interface Step {
  key: string;
  icon: string;
  title: string;
  detail: string;
}

const STEPS: Step[] = [
  { key: "integrity", icon: "integrity", title: "Integrity", detail: "every tool's sha256 checked" },
  { key: "analysis", icon: "findings", title: "Analysis", detail: "6 scanner families" },
  { key: "normalize", icon: "normalize", title: "Normalize", detail: "finding.v1, stable id" },
  { key: "score", icon: "score", title: "Score", detail: "100 × S × E × X × R" },
  { key: "decide", icon: "policies", title: "Decide", detail: "Rego: PASS · WARN · BLOCK" },
  { key: "sign", icon: "sign", title: "Sign", detail: "Cosign + 4 attestations" },
];

interface Scenario {
  key: string;
  label: string;
  command: string;
  /** Index of the step that fails, or null when every step passes. */
  failsAt: number | null;
  outcome: string;
  rule: string;
}

const SCENARIOS: Scenario[] = [
  { key: "clean", label: "Clean change", command: "git push origin feature/checkout", failsAt: null,
    outcome: "Signed. It ships.", rule: "PASS" },
  { key: "tampered", label: "Tampered scanner", command: "grype binary does not match its pinned sha256", failsAt: 0,
    outcome: "BLOCK", rule: "SC-010 · fail closed" },
  { key: "p0", label: "P0 finding", command: "pyyaml 5.3.1 · CVE-2020-14343 · reachable", failsAt: 4,
    outcome: "BLOCK", rule: "SC-002 · P0 not waived" },
];

const STEP_MS = 520;

/** Which steps have run, for a scenario played from the start: -1 before the first, STEPS.length when done. */
function usePlayback(scenario: Scenario, replay: number) {
  const last = scenario.failsAt ?? STEPS.length - 1;
  const [reached, setReached] = useState(() => (motionAllowed() ? -1 : last));
  useEffect(() => {
    if (!motionAllowed()) {
      setReached(last);
      return;
    }
    setReached(-1);
    let index = -1;
    const timer = window.setInterval(() => {
      index += 1;
      setReached(index);
      if (index >= last) window.clearInterval(timer);
    }, STEP_MS);
    return () => window.clearInterval(timer);
  }, [last, replay]);
  return { reached, done: reached >= last };
}

type StepState = "idle" | "run" | "ok" | "fail" | "skip";

function stepState(index: number, scenario: Scenario, reached: number): StepState {
  if (scenario.failsAt !== null && index > scenario.failsAt) return reached >= scenario.failsAt ? "skip" : "idle";
  if (index === reached + 1) return "run";
  if (index > reached) return "idle";
  return scenario.failsAt === index ? "fail" : "ok";
}

function Mark({ state }: { state: StepState }) {
  if (state === "ok") {
    return (
      <span className="check-pop grid h-5 w-5 place-items-center rounded-full bg-ok text-[#04110a]" aria-label="passed">
        <svg viewBox="0 0 16 16" className="h-3 w-3" fill="none" stroke="currentColor" strokeWidth={2.4} aria-hidden="true">
          <path d="m3.5 8.5 3 3 6-7" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
      </span>
    );
  }
  if (state === "fail") {
    return (
      <span className="check-pop grid h-5 w-5 place-items-center rounded-full bg-red-600 text-[#fff]" aria-label="failed">
        <svg viewBox="0 0 16 16" className="h-3 w-3" fill="none" stroke="currentColor" strokeWidth={2.4} aria-hidden="true">
          <path d="m4.5 4.5 7 7m0-7-7 7" strokeLinecap="round" />
        </svg>
      </span>
    );
  }
  if (state === "skip") return <span className="font-mono text-[0.65rem] text-slate-400">skipped</span>;
  if (state === "run") return <span className="spinner h-5 w-5 rounded-full" aria-label="running" />;
  return <span className="h-5 w-5 rounded-full ring-1 ring-slate-300" aria-hidden="true" />;
}

function PipelineDemo() {
  const [chosen, setChosen] = useState(0);
  const [replay, setReplay] = useState(0);
  const [touched, setTouched] = useState(false);
  const scenario = SCENARIOS[chosen] ?? SCENARIOS[0]!;
  const { reached, done } = usePlayback(scenario, replay);

  // Until someone picks a scenario, the demo plays the three in turn.
  useEffect(() => {
    if (touched || !done || !motionAllowed()) return;
    const next = window.setTimeout(() => setChosen((value) => (value + 1) % SCENARIOS.length), 2600);
    return () => window.clearTimeout(next);
  }, [done, touched]);

  const blocked = scenario.failsAt !== null;
  return (
    <div className="frame mx-auto max-w-6xl">
      <div className="tray">
        <div className="mb-4 flex flex-wrap items-center gap-2" role="group" aria-label="Scenario">
          {SCENARIOS.map((item, index) => (
            <button key={item.key} type="button"
              onClick={() => { setTouched(true); setChosen(index); setReplay((value) => value + 1); }}
              aria-pressed={index === chosen}
              className={`rounded-full px-3 py-1 font-mono text-xs transition-colors ${index === chosen
                ? "bg-accent text-[#fff]" : "text-slate-600 ring-1 ring-slate-300 hover:text-slate-900 hover:ring-slate-400"}`}>
              {item.label}
            </button>
          ))}
          <span className="ml-auto font-mono text-[0.65rem] text-slate-400">illustration of the documented rules</span>
        </div>
        <div className="mb-4 flex items-center gap-3 rounded-lg bg-white px-4 py-3 text-sm ring-1 ring-slate-200">
          <span className="rounded-full px-2.5 py-0.5 font-mono text-xs text-sky-700 ring-1 ring-sky-400/60">change:</span>
          <span key={scenario.key} className="typed font-mono text-[0.8rem] text-slate-800">{scenario.command}</span>
          <span className="caret" aria-hidden="true" />
        </div>
        <ol className="grid grid-cols-2 gap-3 sm:grid-cols-4 xl:grid-cols-7" aria-label="The path of a change">
          {STEPS.map((step, index) => {
            const state = stepState(index, scenario, reached);
            return (
              <li key={step.key} data-state={state} data-testid={`step-${step.key}`}
                className={`pipe-step step-link relative rounded-xl p-3.5 ${state === "fail" ? "pipe-fail" : ""}`}>
                <div className="flex items-center justify-between font-mono text-[0.7rem] text-slate-500">
                  <span>{index}.</span>
                  <Mark state={state} />
                </div>
                <div className="mt-3 flex items-center gap-1.5 text-sm font-semibold text-slate-900">
                  <Icon name={step.icon} className="h-3.5 w-3.5 shrink-0 text-slate-500" />
                  {step.title}
                </div>
                <div className="mt-1 font-mono text-[0.68rem] leading-snug text-slate-500">{step.detail}</div>
              </li>
            );
          })}
          <li data-testid="outcome"
            className={`pipe-outcome rounded-xl p-3.5 ${done ? (blocked ? "is-block" : "is-pass") : ""}`}>
            <div className="flex items-center justify-between font-mono text-[0.7rem]">
              <span>{done ? scenario.rule : "…"}</span>
              <Icon name="arrow" className="h-3.5 w-3.5 -rotate-45" />
            </div>
            <div className="mt-3 font-mono text-sm font-semibold">{done ? scenario.outcome : "deciding"}</div>
          </li>
        </ol>
      </div>
    </div>
  );
}

/** The live numbers, from GET /metrics. No data and errors say so; neither shows zeros. */
function LiveStrip() {
  const metrics = useQuery({ queryKey: ["metrics"], queryFn: getMetrics });
  if (metrics.isPending) return <p className="text-center font-mono text-xs text-slate-500">Reading the platform…</p>;
  if (metrics.isError) {
    return <p className="text-center font-mono text-xs text-slate-500">The platform API could not be read.</p>;
  }
  const samples = openFindings(metrics.data);
  if (samples === null) {
    return (
      <p className="text-center font-mono text-xs text-slate-500">
        No release run of the default branch has been recorded yet.
      </p>
    );
  }
  const byPriority = totalBy(samples, "priority");
  const byCategory = totalBy(samples, "category");
  const total = samples.reduce((sum, sample) => sum + sample.value, 0);
  const families = [...byCategory.values()].filter((value) => value > 0).length;
  const stats = [
    { id: "open", value: total, label: "open findings on the default branch" },
    { id: "p0", value: byPriority.get("P0") ?? 0, label: "P0: block unless waived" },
    { id: "p1", value: byPriority.get("P1") ?? 0, label: "P1: warn" },
    { id: "families", value: families, label: "scanner families with findings" },
  ];
  return (
    <dl className="stagger grid grid-cols-2 gap-px overflow-hidden rounded-2xl bg-slate-200 ring-1 ring-slate-200 lg:grid-cols-4">
      {stats.map((stat) => (
        <div key={stat.id} className="bg-slate-50 px-6 py-6">
          <dd className="font-mono text-4xl font-semibold tabular-nums text-slate-900" data-testid={`live-${stat.id}`}>
            <CountUp value={stat.value} />
          </dd>
          <dt className="mt-2 text-sm text-slate-500">{stat.label}</dt>
        </div>
      ))}
    </dl>
  );
}

const STAGES = [
  { icon: "findings", title: "Scan everything.", to: "/findings", page: "Findings",
    text: "Gitleaks, Opengrep, Syft and Grype, Trivy and zizmor run on every change, each pinned by its sha256 and configured by SentinelCI, never by the repository it scans.",
    snippet: "6 tools · pinned · a timeout is a BLOCK" },
  { icon: "score", title: "Rank the real risk.", to: "/overview", page: "Overview",
    text: "The same CVE does not weigh the same everywhere: severity, EPSS and the KEV catalogue, exposure and reachability give each finding a score and a priority from P0 to P4.",
    snippet: "risk = 100 × S × E × X × R" },
  { icon: "policies", title: "Decide with policy as code.", to: "/policies", page: "Policies & waivers",
    text: "Rego rules decide PASS, WARN or BLOCK. They are read from the base branch, so a pull request cannot change the rules that judge it; waivers are named, justified and expire.",
    snippet: "SC-001 … SC-011 · replayable" },
  { icon: "releases", title: "Prove every release.", to: "/releases", page: "Releases",
    text: "A release is signed with the evidence of its decision: SBOM, vulnerabilities, provenance. The cluster's admission control refuses any image that cannot show it.",
    snippet: "sentinel verify · 16 checks" },
  { icon: "remediation", title: "Fix, then verify the fix.", to: "/remediations", page: "Remediation",
    text: "A proposed fix is opened as a pull request and marked verified only when the build, the tests and a fresh scan agree. A person merges it; the bot never does.",
    snippet: "PROPOSED → VERIFIED" },
];

/** Adds `in` to each `.reveal` child once it scrolls into view; without IntersectionObserver, all at once. */
function useReveal() {
  const root = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const items = root.current ? [...root.current.querySelectorAll<HTMLElement>(".reveal")] : [];
    if (!motionAllowed() || typeof IntersectionObserver === "undefined") {
      items.forEach((item) => item.classList.add("in"));
      return;
    }
    const watcher = new IntersectionObserver((entries) => {
      for (const entry of entries) {
        if (entry.isIntersecting) {
          entry.target.classList.add("in");
          watcher.unobserve(entry.target);
        }
      }
    }, { rootMargin: "0px 0px -12% 0px" });
    items.forEach((item) => watcher.observe(item));
    return () => watcher.disconnect();
  }, []);
  return root;
}

const PAGES = [
  { to: "/overview", icon: "overview", title: "Overview", text: "Open findings by priority and scanner family." },
  { to: "/findings", icon: "findings", title: "Findings", text: "Every finding, its score factors and its AI explanation." },
  { to: "/releases", icon: "releases", title: "Releases", text: "Each decision, and what verify found on the image." },
  { to: "/supply-chain", icon: "supply", title: "Supply chain", text: "SBOM, provenance and the attestations of a release." },
  { to: "/remediations", icon: "remediation", title: "Remediation", text: "Proposed fixes and how their verification went." },
  { to: "/runs", icon: "runs", title: "Runs", text: "Every gate run, its context and its verdict." },
  { to: "/policies", icon: "policies", title: "Policies & waivers", text: "Rule counts and the waivers in force." },
];

/** A card lit by a spot that follows the pointer. */
function spotlight(event: MouseEvent<HTMLElement>) {
  const box = event.currentTarget.getBoundingClientRect();
  event.currentTarget.style.setProperty("--mx", `${event.clientX - box.left}px`);
  event.currentTarget.style.setProperty("--my", `${event.clientY - box.top}px`);
}

/** A card that leans toward the pointer, lit where the pointer is. */
function tilt(event: MouseEvent<HTMLElement>) {
  spotlight(event);
  if (!motionAllowed()) return;
  const box = event.currentTarget.getBoundingClientRect();
  const x = (event.clientX - box.left) / box.width - 0.5;
  const y = (event.clientY - box.top) / box.height - 0.5;
  event.currentTarget.style.setProperty("--rx", `${(-y * 8).toFixed(2)}deg`);
  event.currentTarget.style.setProperty("--ry", `${(x * 10).toFixed(2)}deg`);
}

function untilt(event: MouseEvent<HTMLElement>) {
  event.currentTarget.style.setProperty("--rx", "0deg");
  event.currentTarget.style.setProperty("--ry", "0deg");
}

const TOOLS = ["Gitleaks", "Opengrep", "Syft", "Grype", "Trivy", "zizmor", "OPA · Rego", "Cosign", "in-toto", "CycloneDX",
  "Kyverno", "Argo CD", "kind", "Prometheus", "Grafana", "Ollama"];

/** How far the stages have scrolled past the middle of the screen, 0 to 1, as --p on the element. */
function useScrollProgress() {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const element = ref.current;
    if (!element || !motionAllowed()) {
      element?.style.setProperty("--p", "1");
      return;
    }
    let frame = 0;
    const update = () => {
      frame = 0;
      const box = element.getBoundingClientRect();
      const middle = window.innerHeight * 0.6;
      const progress = Math.min(1, Math.max(0, (middle - box.top) / box.height));
      element.style.setProperty("--p", progress.toFixed(4));
    };
    const onScroll = () => { if (!frame) frame = requestAnimationFrame(update); };
    update();
    window.addEventListener("scroll", onScroll, { passive: true });
    window.addEventListener("resize", onScroll);
    return () => {
      window.removeEventListener("scroll", onScroll);
      window.removeEventListener("resize", onScroll);
      cancelAnimationFrame(frame);
    };
  }, []);
  return ref;
}

/** The hero's background: points of light that drift, link up when close and lean away from the pointer.
 * It draws only while motion is allowed and the tab is visible. */
function HeroField() {
  const canvas = useRef<HTMLCanvasElement>(null);
  useEffect(() => {
    const element = canvas.current;
    if (!element || !motionAllowed()) return;
    const context = element.getContext("2d");
    if (!context) return;
    const ratio = Math.min(2, window.devicePixelRatio || 1);
    let width = 0;
    let height = 0;
    const pointer = { x: -9999, y: -9999 };
    const points = Array.from({ length: 70 }, () => ({
      x: Math.random(), y: Math.random(), vx: (Math.random() - 0.5) * 0.00035, vy: (Math.random() - 0.5) * 0.00035,
      r: Math.random() * 1.4 + 0.6,
    }));
    const resize = () => {
      width = element.clientWidth;
      height = element.clientHeight;
      element.width = width * ratio;
      element.height = height * ratio;
      context.setTransform(ratio, 0, 0, ratio, 0, 0);
    };
    const move = (event: PointerEvent) => {
      const box = element.getBoundingClientRect();
      pointer.x = event.clientX - box.left;
      pointer.y = event.clientY - box.top;
    };
    let frame = 0;
    const draw = () => {
      context.clearRect(0, 0, width, height);
      const placed = points.map((point) => {
        point.x = (point.x + point.vx + 1) % 1;
        point.y = (point.y + point.vy + 1) % 1;
        let x = point.x * width;
        let y = point.y * height;
        const dx = x - pointer.x;
        const dy = y - pointer.y;
        const distance = Math.hypot(dx, dy);
        if (distance < 140 && distance > 0) {
          const push = (1 - distance / 140) * 28;
          x += (dx / distance) * push;
          y += (dy / distance) * push;
        }
        return { x, y, r: point.r };
      });
      for (let i = 0; i < placed.length; i++) {
        const a = placed[i]!;
        for (let j = i + 1; j < placed.length; j++) {
          const b = placed[j]!;
          const d = Math.hypot(a.x - b.x, a.y - b.y);
          if (d < 130) {
            context.strokeStyle = `rgba(96, 150, 255, ${(0.22 * (1 - d / 130)).toFixed(3)})`;
            context.lineWidth = 1;
            context.beginPath();
            context.moveTo(a.x, a.y);
            context.lineTo(b.x, b.y);
            context.stroke();
          }
        }
      }
      for (const point of placed) {
        context.fillStyle = "rgba(156, 196, 255, 0.75)";
        context.beginPath();
        context.arc(point.x, point.y, point.r, 0, Math.PI * 2);
        context.fill();
      }
      frame = requestAnimationFrame(draw);
    };
    const visibility = () => {
      cancelAnimationFrame(frame);
      if (!document.hidden) frame = requestAnimationFrame(draw);
    };
    resize();
    frame = requestAnimationFrame(draw);
    const watcher = new ResizeObserver(resize);
    watcher.observe(element);
    window.addEventListener("pointermove", move, { passive: true });
    document.addEventListener("visibilitychange", visibility);
    return () => {
      cancelAnimationFrame(frame);
      watcher.disconnect();
      window.removeEventListener("pointermove", move);
      document.removeEventListener("visibilitychange", visibility);
    };
  }, []);
  return <canvas ref={canvas} className="hero-field" aria-hidden="true" />;
}

const HEADLINE = ["The", "gate", "that", "ships", "only", "what", "it", "can", "prove."];

export function HomePage() {
  const root = useReveal();
  const stages = useScrollProgress();
  return (
    <div ref={root} className="home">
      <section className="hero relative overflow-hidden px-6 pb-20 pt-20" onMouseMove={spotlight}>
        <HeroField />
        <div className="hero-spot" aria-hidden="true" />
        <div className="relative mx-auto max-w-4xl text-center">
          <p className="eyebrow mb-6">DevSecOps gate · policy as code · open source</p>
          <h1 className="mb-6 text-5xl font-bold leading-[1.06] sm:text-6xl">
            {HEADLINE.map((word, index) => (
              <Fragment key={index}>
                <span className={index === HEADLINE.length - 1 ? "word shimmer" : "word"} style={{ "--i": index } as CSSProperties}>{word}</span>{" "}
              </Fragment>
            ))}
          </h1>
          <p className="mx-auto mb-9 max-w-2xl text-lg text-slate-700">
            Every change is scanned, scored and judged by testable policy. Releases carry the evidence behind their
            verdict. AI explains and proposes fixes; it never decides.
          </p>
          <div className="mb-16 flex flex-wrap items-center justify-center gap-3">
            <Link to="/overview" className="btn-blue inline-flex items-center gap-2 px-5 py-2.5 text-sm">
              Open the console <Icon name="arrow" className="h-4 w-4" />
            </Link>
            <Link to="/findings"
              className="inline-flex items-center gap-2 rounded-md px-5 py-2.5 text-sm font-semibold text-slate-900 ring-1 ring-slate-300 transition-colors hover:bg-slate-100">
              Browse findings
            </Link>
          </div>
        </div>
        <div className="relative">
          <PipelineDemo />
        </div>
      </section>

      <section className="mb-20" aria-label="Tools the gate runs and checks">
        <p className="eyebrow mb-6 text-center">Assembled from tools people already trust</p>
        <div className="marquee">
          <div className="marquee-track">
            {[...TOOLS, ...TOOLS].map((tool, index) => (
              <span key={index} className="marquee-item" aria-hidden={index >= TOOLS.length}>{tool}</span>
            ))}
          </div>
        </div>
      </section>

      <section className="mx-auto max-w-6xl px-6 pb-24">
        <p className="eyebrow mb-5 text-center">Right now</p>
        <LiveStrip />
      </section>

      <section className="mx-auto max-w-6xl px-6 pb-24">
        <p className="eyebrow mb-3 text-center">Stage by stage</p>
        <h2 className="mb-14 text-center text-4xl">How a change earns its way out</h2>
        <div ref={stages} className="stages relative">
          <span className="stages-fill" aria-hidden="true" />
          {STAGES.map((stage, index) => (
            <div key={stage.title}
              className={`reveal grid gap-8 border-t border-slate-200 py-14 md:grid-cols-2 ${index % 2 ? "md:[&>div]:col-start-2" : ""}`}>
              <div className={index % 2 ? "md:pl-12" : "md:pr-12"}>
                <span className="mb-5 grid h-9 w-9 place-items-center rounded-lg bg-emerald-100 text-emerald-700 ring-1 ring-emerald-700/30">
                  <Icon name={stage.icon} className="h-4 w-4" />
                </span>
                <h3 className="mb-3 text-xl font-bold text-slate-900">{stage.title}</h3>
                <p className="mb-5 leading-relaxed text-slate-600">{stage.text}</p>
                <div className="flex flex-wrap items-center gap-4">
                  <code className="rounded-lg bg-white px-3.5 py-2.5 text-xs text-slate-700 ring-1 ring-slate-200">{stage.snippet}</code>
                  <Link to={stage.to} className="text-sm font-semibold text-sky-700">{stage.page} →</Link>
                </div>
              </div>
            </div>
          ))}
        </div>
      </section>

      <section className="mx-auto max-w-6xl px-6 pb-24">
        <p className="eyebrow mb-3 text-center">The console</p>
        <h2 className="mb-10 text-center text-4xl">Everything the gate decided, one click away</h2>
        <ul className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          {PAGES.map((page) => (
            <li key={page.to} className="reveal">
              <Link to={page.to} onMouseMove={tilt} onMouseLeave={untilt} className="spot-card group block h-full rounded-2xl p-5">
                <span className="mb-4 grid h-9 w-9 place-items-center rounded-lg bg-sky-100 text-sky-700 ring-1 ring-sky-400/40">
                  <Icon name={page.icon} className="h-4 w-4" />
                </span>
                <span className="mb-1.5 flex items-center justify-between text-base font-bold text-slate-900">
                  {page.title}
                  <Icon name="arrow" className="h-4 w-4 text-slate-400 transition-transform group-hover:translate-x-1 group-hover:text-slate-900" />
                </span>
                <span className="block text-sm leading-relaxed text-slate-500">{page.text}</span>
              </Link>
            </li>
          ))}
        </ul>
      </section>

      <section className="rings-band relative overflow-hidden border-y border-slate-200">
        <div className="rings" aria-hidden="true">
          <span /><span /><span /><span />
          <i className="orbit"><b /></i>
          <i className="orbit orbit-2"><b /></i>
        </div>
        <div className="relative mx-auto max-w-6xl px-6 py-20">
          <p className="eyebrow mb-4">The rule we never break</p>
          <h2 className="mb-5 max-w-xl text-4xl leading-tight">Deterministic code decides. AI only advises.</h2>
          <p className="mb-8 max-w-xl leading-relaxed text-slate-600">
            The scoring, policy and enrichment code cannot import the AI package; an import contract enforces it in CI.
            A model's explanation is shown beside a finding, never fed back into a verdict.
          </p>
          <Link to="/policies" className="btn-blue inline-flex items-center gap-2 px-5 py-2.5 text-sm">
            Read the policies <Icon name="arrow" className="h-4 w-4" />
          </Link>
        </div>
      </section>
    </div>
  );
}
