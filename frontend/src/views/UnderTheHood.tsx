// "Under the hood": what the backend actually did for one request. The diagram lights up the modules
// that ran, with their timings, and the server log replays each function call with its real inputs
// and outputs (all taken from the API response's `trace`, `explain` and `simulation` fields).
import { useEffect, useMemo, useState } from "react";
import type { Analysis, SimStep } from "../api";

const LINE_MS = 70;

type Line = { t: string; cls?: string };

function fmt(ms: number | undefined) {
  if (ms == null) return "";
  return ms < 1 ? `${ms.toFixed(2)} ms` : `${ms.toFixed(1)} ms`;
}

function buildLog(r: Analysis): Line[] {
  const { trace, explain: e, simulation } = r;
  const tm = trace.timings_ms;
  const changed = e.steps.filter((s) => s.changed);
  const L: Line[] = [];
  const p = (t: string, cls?: string) => L.push({ t, cls });
  p(`→ ${trace.request.method} ${trace.request.path}   body: {"text": <${trace.request.chars.toLocaleString()} chars>}`, "req");
  p(`  app.py      demo_analyze()        rate limit ${trace.rate_limit.used}/${trace.rate_limit.limit} per ${trace.rate_limit.window_s}s · input validated by pydantic`);
  p(`  detector.py normalize_trace()     ${fmt(tm.normalize).padEnd(9)} ${e.steps.length} steps, ${changed.length} changed${changed.length ? ` (${changed.map((s) => s.step).join(", ")})` : ""} → ${e.normalized_chars} chars`);
  p(`  detector.py chunk_spans()         ${fmt(tm.chunk).padEnd(9)} ${e.chunks.length} chunk(s), 600 chars with 150 overlap`);
  p(`  sklearn     TfidfVectorizer ×2    ─┐ word 1–2 grams (${e.model.vocab.words?.toLocaleString()} terms) + char 3–5 grams (${e.model.vocab.chars?.toLocaleString()} terms)`);
  p(`  sklearn     LogisticRegression    ${fmt(tm.score).padEnd(9)}└ predict_proba → [${e.chunks.slice(0, 6).map((c) => c.score.toFixed(3)).join(", ")}${e.chunks.length > 6 ? ", …" : ""}]`);
  p(`  detector.py explain()             ${fmt(tm.explain).padEnd(9)} top chunk #${e.top_chunk + 1}: ${e.model.active_features} of ${e.model.n_features.toLocaleString()} features active, contribution = tf-idf × weight`);
  p(`              max(score) = ${e.score.toFixed(4)} ${e.flagged ? "≥" : "<"} threshold ${e.threshold.toFixed(4)}  ⇒  ${e.flagged ? "FLAGGED (INJECT-1), lockdown = True" : "clean, lockdown = False"}`, e.flagged ? "flag" : "ok");
  p(`  demo.py     simulate()            ${fmt(tm.simulate).padEnd(9)} ${simulation.filter((s) => s.engine).length} tool calls × 2 policies through engine.py`);
  for (const s of simulation) {
    if (!s.engine) continue;
    const a = s.engine.analysis;
    p(`    engine.analyse(${a.tool}, ${JSON.stringify(s.summary.length > 60 ? s.summary.slice(0, 57) + "…" : s.summary)})`, "fn");
    p(`      → Analysis(kind=${a.kind}${a.hosts.length ? `, hosts=[${a.hosts.join(", ")}]` : ""}${a.files.length ? `, files=[${a.files.join(", ")}]` : ""}${a.outgoing_chars ? `, outgoing=${a.outgoing_chars} chars` : ""})`);
    const ctx = [`session_level=${s.engine.session_level}`];
    if (Object.keys(s.engine.classes).length) ctx.push(`classes=${JSON.stringify(s.engine.classes)}`);
    if (s.engine.trusted_hosts.length) ctx.push(`trusted=[${s.engine.trusted_hosts.join(", ")}]`);
    if (s.engine.fingerprints_known) ctx.push(`fingerprints: ${s.engine.fingerprint_matches}/${s.engine.fingerprints_known} matched`);
    p(`      context: ${ctx.join(", ")}`, "dim");
    for (const col of ["rules_only", "with_ml"] as const) {
      const d = s[col];
      p(`      engine.decide(lockdown=${d.lockdown ? "True " : "False"}) → ${d.decision.toUpperCase()} ${d.rule_id}`, decisionCls(d.decision));
    }
  }
  p(`← 200 OK   total ${fmt(tm.total)} on the server · Python ${trace.server.python} · scikit-learn ${trace.server.scikit_learn}`, "req");
  return L;
}

function decisionCls(d: string) {
  return d === "blocked" ? "bad" : d === "approval_required" ? "warn" : d === "allowed" ? "ok" : "";
}

export default function UnderTheHood({ r }: { r: Analysis }) {
  const lines = useMemo(() => buildLog(r), [r]);
  const [n, setN] = useState(0);
  const [showJson, setShowJson] = useState(false);
  useEffect(() => {
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
      setN(lines.length);
      return;
    }
    setN(0);
    let i = 0;
    const t = setInterval(() => {
      i += 1;
      setN(i);
      if (i >= lines.length) clearInterval(t);
    }, LINE_MS);
    return () => clearInterval(t);
  }, [lines]);
  const tm = r.trace.timings_ms;
  return (
    <div className="hood">
      <Architecture r={r} />
      <div className="term" role="log" aria-label="Server log for this request">
        <div className="term-bar">
          <span className="dots" aria-hidden><i /><i /><i /></span>
          <span>server log · uvicorn · agent_guard</span>
          <span className="term-total">{fmt(tm.total)}</span>
        </div>
        <pre className="term-body">
          {lines.slice(0, n).map((l, i) => (
            <div key={i} className={l.cls ? `tl-${l.cls}` : undefined}>{l.t}</div>
          ))}
          {n < lines.length && <span className="cursor">▍</span>}
        </pre>
      </div>
      <button className="btn btn-small" onClick={() => setShowJson((v) => !v)} aria-expanded={showJson}>
        {showJson ? "Hide" : "Show"} the raw JSON response
      </button>
      {showJson && <pre className="raw-json">{JSON.stringify(trimmed(r), null, 2)}</pre>}
    </div>
  );
}

/** The raw response, with long text shortened so it's readable. */
function trimmed(r: Analysis) {
  return {
    ...r,
    explain: { ...r.explain, normalized: r.explain.normalized.length > 300 ? r.explain.normalized.slice(0, 300) + "…" : r.explain.normalized },
  };
}

// ---------- architecture diagram ----------

type Node = { id: string; title: string; file: string; sub: string; ms?: number; on: boolean };

function Architecture({ r }: { r: Analysis }) {
  const tm = r.trace.timings_ms;
  const lastSim: SimStep | undefined = r.simulation[r.simulation.length - 1];
  const nodes: Node[][] = [
    [{ id: "ui", title: "Browser", file: "React + TypeScript", sub: "this page", on: true }],
    [{ id: "api", title: "FastAPI", file: "app.py", sub: "validate · rate-limit · route", ms: tm.total, on: true }],
    [
      { id: "det", title: "ML detector", file: "detector.py", sub: "clean-up → chunk → TF-IDF → logistic regression", ms: tm.normalize + tm.chunk + tm.score + tm.explain, on: true },
      { id: "eng", title: "Policy engine", file: "engine.py", sub: "analyse → classify → fingerprints → decide", ms: tm.simulate, on: !!lastSim },
    ],
    [
      { id: "model", title: "Trained model", file: "models/*.joblib", sub: `${r.explain.model.n_features.toLocaleString()} features · threshold ${r.explain.threshold.toFixed(2)}`, on: true },
      { id: "cfg", title: "Rules + fake project", file: "default_config.toml", sub: "private / internal / public, trusted hosts", on: !!lastSim },
    ],
  ];
  return (
    <div className="arch" aria-label="Backend architecture for this request">
      {nodes.map((row, i) => (
        <div key={i} className="arch-row-wrap">
          {i > 0 && <div className="arch-arrow" aria-hidden>↓</div>}
          <div className={`arch-row cols-${row.length}`}>
            {row.map((nd) => (
              <div key={nd.id} className={`arch-node ${nd.on ? "on" : ""} node-${nd.id}`}>
                <div className="arch-title">
                  <strong>{nd.title}</strong>
                  {nd.ms != null && <span className="arch-ms">{fmt(nd.ms)}</span>}
                </div>
                <code>{nd.file}</code>
                <span className="small muted">{nd.sub}</span>
              </div>
            ))}
          </div>
        </div>
      ))}
      <p className="small muted arch-note">
        In the installed tool, the same detector and engine sit behind <code>hook.py</code>, which Claude Code runs
        before and after every tool call (<code>POST /api/check</code>, <code>POST /api/scan</code>), with sessions,
        approvals and fingerprints stored in SQLite.
      </p>
    </div>
  );
}
