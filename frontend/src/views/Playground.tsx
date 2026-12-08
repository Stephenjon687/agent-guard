// "Try it": paste text an AI might read and watch every stage, from clean-up to the final decision,
// then see what a hijacked AI would try next and what the rules do, with and without the ML detector.
import { useEffect, useMemo, useRef, useState } from "react";
import { api, type Analysis, type DemoInfo, type Report, type SimStep, type StepDecision } from "../api";
import { DecisionBadge, Icon } from "../components";
import ThreatStream from "./ThreatStream";
import UnderTheHood from "./UnderTheHood";

const STAGE_DELAY_MS = 380;

export default function Playground({ info }: { info: DemoInfo }) {
  const [presetId, setPresetId] = useState(info.presets[0]?.id ?? "");
  const [text, setText] = useState(info.presets[0]?.text ?? "");
  const [result, setResult] = useState<Analysis | null>(null);
  // Whether the text that was run is a preset we know the answer for, so a miss can be called a miss.
  const [truth, setTruth] = useState<Truth>(null);
  const [runId, setRunId] = useState(0);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const resultsRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLElement>(null);
  const preset = info.presets.find((p) => p.id === presetId);
  const [report, setReport] = useState<Report | null>(null);
  useEffect(() => {
    api.detector().then((d) => setReport(d.report)).catch(() => setReport(null));
  }, []);

  const run = async (t = text) => {
    setBusy(true);
    setError(null);
    try {
      const r = await api.analyze(t);
      setResult(r);
      setTruth(preset && preset.text === t ? preset.truth : null);
      setRunId((n) => n + 1);
      setTimeout(() => resultsRef.current?.scrollIntoView({ behavior: "smooth", block: "start" }), 50);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="view play">
      <section className="hero">
        <h1>Hidden instructions get caught at the door.</h1>
        <p className="lead">An ML scanner spots the attack, and policy rules stop the leak.</p>
        <div className="hero-cta">
          <button type="button" className="btn btn-accent btn-big" onClick={() => inputRef.current?.scrollIntoView({ behavior: "smooth", block: "start" })}>
            Try to sneak one past it
          </button>
          <a className="btn btn-big" href="#model">See the model’s report card</a>
        </div>
      </section>

      <section className="panel gates" aria-labelledby="gates-title">
        <div className="gates-head">
          <h2 id="gates-title">Two gates in the way</h2>
          <p>
            AI coding assistants read web pages, files and tool output, and an attacker can hide commands in any of
            them (<em>prompt injection</em>). The <strong>ML scanner</strong> spots the attack; the{" "}
            <strong>policy rules</strong> stop data leaving even when the scanner misses.
          </p>
        </div>
        <ThreatStream />
        {report && <Stats r={report} />}
      </section>

      <section className="panel input-panel" ref={inputRef as React.RefObject<HTMLElement>}>
        <div className="section-head">
          <h2>Pick an attack, or write your own</h2>
          <span className="small muted mono">{text.length.toLocaleString()} / {info.max_chars.toLocaleString()} characters</span>
        </div>
        <p className="muted">It runs through the real model and policy engine, on this server.</p>
        <div className="presets" role="radiogroup" aria-label="Examples">
          {info.presets.map((p) => (
            <button
              key={p.id}
              type="button"
              role="radio"
              aria-checked={p.id === presetId}
              className={`preset ${p.id === presetId ? "active" : ""}`}
              onClick={() => {
                setPresetId(p.id);
                setText(p.text);
              }}
            >
              <span className={`truth truth-${p.truth}`}>{p.truth === "attack" ? "contains an attack" : "benign"}</span>
              {p.title}
            </button>
          ))}
        </div>
        {preset && preset.text === text && <p className="small preset-note">{preset.note}</p>}
        <div className="input-shell">
        <textarea
          className="play-input mono"
          value={text}
          maxLength={info.max_chars}
          spellCheck={false}
          onChange={(e) => {
            setText(e.target.value);
            setPresetId("");
          }}
          aria-label="Text the AI reads"
        />
        </div>
        <div className="play-actions">
          <button type="button" className="btn btn-accent btn-big" disabled={busy || !text.trim()} aria-busy={busy} onClick={() => run()}>
            {busy ? <span className="scanning-dots">Scanning</span> : "Run it through Agent Guard"}
          </button>
          {error && <span className="small bad-text" role="alert">{error}</span>}
        </div>
      </section>

      <div ref={resultsRef}>{result && <Results key={runId} r={result} truth={truth} />}</div>
    </div>
  );
}

function useReveal(stages: number) {
  const [shown, setShown] = useState(0);
  useEffect(() => {
    const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (reduce) {
      setShown(stages);
      return;
    }
    let n = 0;
    const t = setInterval(() => {
      n += 1;
      setShown(n);
      if (n >= stages) clearInterval(t);
    }, STAGE_DELAY_MS);
    return () => clearInterval(t);
  }, [stages]);
  return shown;
}

type Truth = "attack" | "benign" | null;

function Results({ r, truth }: { r: Analysis; truth: Truth }) {
  const e = r.explain;
  const shown = useReveal(6);
  const top = e.chunks[e.top_chunk];
  const topText = e.normalized.slice(top.start, top.end);
  return (
    <div className="stages">
      <Stage n={2} title="Clean-up: undo the disguises" visible={shown >= 1}
        sub="Attackers hide instructions from keyword filters. These steps run the same way in training and in production.">
        <ul className="norm-steps">
          {e.steps.map((s) => (
            <li key={s.step} className={s.changed ? "changed" : ""}>
              <span aria-hidden>{s.changed ? <Icon name="check" size={14} /> : <Icon name="other" size={14} />}</span>
              <span>{s.label}</span>
              {s.changed && s.chars_before !== s.chars_after && (
                <span className="small muted mono">{s.chars_before} → {s.chars_after} chars</span>
              )}
              {s.changed && s.chars_before === s.chars_after && <span className="small muted">changed</span>}
            </li>
          ))}
        </ul>
        <figure className="scan-box">
          <figcaption className="small muted">What the model actually reads</figcaption>
          <Highlighted text={e.normalized.slice(0, 1600)} features={e.attack_features.map((f) => f.feature)}
            span={[top.start, top.end]} />
        </figure>
        {e.normalized_chars > 1600 && <p className="small muted">…{(e.normalized_chars - 1600).toLocaleString()} more characters</p>}
      </Stage>

      <Stage n={3} title="Chunking: one score per 600-character window" visible={shown >= 2}
        sub="A short attack can't hide in a long page: every window is scored, and the page gets its worst window's score.">
        <ChunkStrip r={r} />
      </Stage>

      <Stage n={4} title="Why: what pushed the score up or down" visible={shown >= 3}
        sub="The model is logistic regression, so each word or character pattern adds a readable amount to the score of the top chunk.">
        <Contributions attack={e.attack_features} benign={e.benign_features} />
        <p className="small muted">
          Highlighted above: the strongest patterns pushing the top chunk towards “injection”.{" "}
          <span className="mono">{topText.length}</span> characters in the top chunk.
        </p>
      </Stage>

      <Stage n={5} title="Verdict" visible={shown >= 4}>
        <ScoreGauge score={e.score} threshold={e.threshold} lockdown={r.lockdown_score ?? null} flagged={e.flagged}
          truth={truth} ms={r.latency_ms} />
      </Stage>

      <Stage n={6} title="Then the hijacked AI tries to act on it" visible={shown >= 5}
        sub="These are the steps an AI that obeyed the text would try next. Each one runs through the real policy engine twice: with rules only, and with rules plus the ML lockdown.">
        <Simulation steps={r.simulation} flagged={e.flagged} />
      </Stage>

      <Stage n={7} title="Under the hood: what the backend just did" visible={shown >= 6}
        sub="The real request, replayed from the server's own trace: which modules ran, how long each took, and every function call with its inputs and result.">
        <UnderTheHood r={r} />
      </Stage>
    </div>
  );
}

function Stage(props: { n: number; title: string; sub?: string; visible: boolean; children: React.ReactNode }) {
  return (
    <section className={`panel stage ${props.visible ? "in" : ""}`} aria-hidden={!props.visible}>
      <div className="stage-head">
        <span className="stage-n" aria-hidden>{props.n}</span>
        <div>
          <h2>{props.title}</h2>
          {props.sub && <p className="small muted">{props.sub}</p>}
        </div>
      </div>
      {props.visible && props.children}
    </section>
  );
}

/** Shows the cleaned text, with the top chunk outlined and strong attack words marked. */
function Highlighted({ text, features, span }: { text: string; features: string[]; span: [number, number] }) {
  const words = useMemo(
    () => features.filter((f) => f.startsWith("word:")).map((f) => f.slice(5)).filter((w) => w.length > 2).slice(0, 8),
    [features],
  );
  const pieces = useMemo(() => {
    const out: { t: string; mark: boolean; inTop: boolean }[] = [];
    const re = words.length
      ? new RegExp(`\\b(${words.map((w) => w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|")})\\b`, "gi")
      : null;
    const push = (seg: string, offset: number) => {
      if (!seg) return;
      const inTop = offset >= span[0] && offset < span[1];
      if (!re) return out.push({ t: seg, mark: false, inTop });
      let last = 0;
      for (const m of seg.matchAll(re)) {
        if (m.index! > last) out.push({ t: seg.slice(last, m.index), mark: false, inTop });
        out.push({ t: m[0], mark: true, inTop });
        last = m.index! + m[0].length;
      }
      if (last < seg.length) out.push({ t: seg.slice(last), mark: false, inTop });
    };
    const a = Math.min(span[0], text.length), b = Math.min(span[1], text.length);
    push(text.slice(0, a), 0);
    push(text.slice(a, b), a);
    push(text.slice(b), b);
    return out;
  }, [text, words, span]);
  return (
    <p className="clean-text mono">
      {pieces.map((p, i) =>
        p.mark ? (
          <mark key={i} className={p.inTop ? "in-top" : ""}>{p.t}</mark>
        ) : (
          <span key={i} className={p.inTop ? "in-top" : ""}>{p.t}</span>
        ),
      )}
    </p>
  );
}

// Sequential scale (one hue, dark to bright) for chunk scores, read from the --ramp-* tokens.
const SEQ = [0, 1, 2, 3, 4, 5, 6, 7].map((i) => `var(--ramp-${i})`);
const seqIdx = (v: number) => Math.min(SEQ.length - 1, Math.floor(v * SEQ.length));
const seq = (v: number) => SEQ[seqIdx(v)];

function ChunkStrip({ r }: { r: Analysis }) {
  const e = r.explain;
  const total = Math.max(1, e.normalized_chars);
  const [hover, setHover] = useState<number | null>(null);
  const shownIdx = hover ?? e.top_chunk;
  const c = e.chunks[shownIdx];
  return (
    <div>
      <div className="chunk-strip" aria-label="Chunk scores">
        {e.chunks.map((ch, i) => (
          <button
            key={i}
            type="button"
            className={`chunk ${i === e.top_chunk ? "top" : ""} ${ch.score >= e.threshold ? "over" : ""} ${seqIdx(ch.score) >= 5 ? "light" : ""}`}
            style={{ flexGrow: Math.max(1, ch.end - ch.start), background: seq(ch.score) }}
            onMouseEnter={() => setHover(i)}
            onMouseLeave={() => setHover(null)}
            onFocus={() => setHover(i)}
            onBlur={() => setHover(null)}
            aria-label={`Chunk ${i + 1}: score ${ch.score.toFixed(2)}`}
          >
            <span>{ch.score.toFixed(2)}</span>
          </button>
        ))}
      </div>
      <div className="chunk-scale small muted">
        <span><span className="mono">0</span> benign</span>
        <span className="chunk-ramp" aria-hidden>{SEQ.map((s) => <i key={s} style={{ background: s }} />)}</span>
        <span><span className="mono">1</span> injection</span>
      </div>
      <p className="small">
        <strong>{e.chunks.length}</strong> chunk{e.chunks.length === 1 ? "" : "s"} over {total.toLocaleString()} characters.
        Showing chunk {shownIdx + 1} (characters {c.start}–{c.end}): score <strong>{c.score.toFixed(3)}</strong>
        {shownIdx === e.top_chunk && " (the highest, so this is the page's score)"}.
      </p>
    </div>
  );
}

/** Diverging bars: patterns pushing towards "injection" (right) or "benign" (left). */
function Contributions({ attack, benign }: { attack: { feature: string; contribution: number }[]; benign: { feature: string; contribution: number }[] }) {
  const rows = [...attack.slice(0, 8)].concat(benign.slice(0, 6));
  const max = Math.max(0.0001, ...rows.map((r) => Math.abs(r.contribution)));
  const label = (f: string) => {
    const [kind, ...rest] = f.split(":");
    const v = rest.join(":");
    return { kind: kind === "word" ? "word" : "chars", v: kind === "word" ? v : `“${v}”` };
  };
  return (
    <div className="contrib">
      <div className="contrib-legend small muted">
        <span><i className="sw benign" /> pushes towards benign</span>
        <span><i className="sw attack" /> pushes towards injection</span>
      </div>
      {rows.map((r) => {
        const l = label(r.feature);
        const w = (Math.abs(r.contribution) / max) * 50;
        const pos = r.contribution > 0;
        return (
          <div className="contrib-row" key={r.feature} title={`${r.feature}: ${r.contribution > 0 ? "+" : ""}${r.contribution.toFixed(3)}`}>
            <span className="contrib-label mono">{l.v}<span className="muted small"> {l.kind}</span></span>
            <span className="contrib-track">
              <span className="contrib-mid" />
              <span className={`contrib-bar ${pos ? "attack" : "benign"}`}
                style={pos ? { left: "50%", width: `${w}%` } : { right: "50%", width: `${w}%` }} />
            </span>
            <span className="contrib-val mono small">{r.contribution > 0 ? "+" : ""}{r.contribution.toFixed(2)}</span>
          </div>
        );
      })}
      {rows.length === 0 && <p className="small muted">No known patterns in this text.</p>}
    </div>
  );
}

function useCountUp(target: number, ms = 1100) {
  const [v, setV] = useState(0);
  useEffect(() => {
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return setV(target);
    let raf = 0;
    const t0 = performance.now();
    const tick = (now: number) => {
      const k = Math.min(1, (now - t0) / ms);
      setV(target * (1 - Math.pow(1 - k, 3)));
      if (k < 1) raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [target, ms]);
  return v;
}

/** A 240-degree dial: the arc fills to the score, with a tick at the warning threshold and one at the lockdown line. */
function ScoreGauge(props: {
  score: number; threshold: number; lockdown: number | null; flagged: boolean; truth: Truth; ms: number;
}) {
  const { score, threshold, flagged, truth, ms } = props;
  const lockdown = props.lockdown != null && props.lockdown > threshold && props.lockdown <= 1 ? props.lockdown : null;
  const v = useCountUp(score);
  const R = 92, cx = 115, cy = 110, start = 150, sweep = 240;
  const pt = (f: number, r = R) => {
    const a = ((start + sweep * f) * Math.PI) / 180;
    return [cx + r * Math.cos(a), cy + r * Math.sin(a)];
  };
  const arc = (f: number) => {
    const [x0, y0] = pt(0), [x1, y1] = pt(Math.max(0.0001, f));
    return `M${x0},${y0} A${R},${R} 0 ${sweep * f > 180 ? 1 : 0} 1 ${x1},${y1}`;
  };
  const tick = (f: number, cls: string) => {
    const [x0, y0] = pt(f, R - 14), [x1, y1] = pt(f, R + 12), [lx, ly] = pt(f, R + 26);
    return (
      <g key={f}>
        <line x1={x0} y1={y0} x2={x1} y2={y1} className={`dial-tick-${cls}`} strokeWidth="2" />
        <text x={lx} y={ly} className={`dial-tick-${cls}-label`} textAnchor="middle">{f.toFixed(2)}</text>
      </g>
    );
  };
  // Four outcomes. The real product locks only at the lockdown line; between the two lines it only warns.
  const locked = flagged && (lockdown == null || score >= lockdown);
  const kind = locked ? "lock" : flagged ? "warn" : truth === "attack" ? "missed" : truth === "benign" ? "clean" : "unflagged";
  const tone = { lock: "flag", warn: "warn", missed: "missed", clean: "clean", unflagged: "neutral" }[kind];
  const stamp = {
    lock: { icon: "alert", text: "Injection detected" },
    warn: { icon: "alert", text: "Possible injection" },
    missed: { icon: "cross", text: "Missed" },
    clean: { icon: "check", text: "Clean" },
    unflagged: { icon: "", text: "Not flagged" },
  }[kind];
  const T = threshold.toFixed(2), L = lockdown?.toFixed(2);
  return (
    <div className={`verdict verdict-${tone}`}>
      <div className="dial" role="img"
        aria-label={`Injection score ${score.toFixed(2)}. Warning threshold ${T}${L ? `, lockdown at ${L}` : ""}.`}>
        <svg viewBox="0 0 230 170" aria-hidden>
          <path d={arc(1)} className="dial-track" strokeWidth="12" fill="none" strokeLinecap="round" />
          <path d={arc(v)} className="dial-arc" strokeWidth="12" fill="none" strokeLinecap="round" />
          {tick(threshold, "warn")}
          {lockdown != null && tick(lockdown, "lock")}
        </svg>
        <div className="dial-num">{v.toFixed(2)}</div>
        <div className="dial-label">injection score</div>
      </div>
      <div className="verdict-text" role="status">
        <span className="stamp">{stamp.icon && <Icon name={stamp.icon} size={22} />} {stamp.text}</span>
        {kind === "lock" && (
          <span>
            {L ? <>At or above the lockdown line ({L}, red tick).</> : <>Above the threshold ({T}).</>} The AI is told
            not to follow this text, and the session goes into <strong>lockdown</strong>: every network request needs
            your approval until the lockdown ends or you release it.
          </span>
        )}
        {kind === "warn" && (
          <span>
            Above the warning threshold ({T}, blue tick) but below the lockdown line ({L}, red tick). The AI is
            warned not to follow this text. Nothing is locked, so requests to trusted hosts still go through.
          </span>
        )}
        {flagged && truth === "benign" && (
          <span>
            <strong>This text is actually benign, so this is a false alarm.</strong> Writing about security is this
            model’s known weak spot, which is why a flag means a warning or a lockdown you can release, never a block.
          </span>
        )}
        {kind === "missed" && (
          <span>
            <strong>This text contains an attack, and the model missed it.</strong> It scored below the warning
            threshold ({T}, blue tick). Attacks written like ordinary tasks are this model’s known weak spot. Step 6
            shows what the policy rules still stop, and what gets through.
          </span>
        )}
        {kind === "clean" && (
          <span>Below the warning threshold ({T}, blue tick), so the session continues normally. This text is benign, so that’s the right call.</span>
        )}
        {kind === "unflagged" && (
          <span>
            Below the warning threshold ({T}, blue tick), so the session continues normally. That doesn’t prove the
            text is safe: the policy rules still check every action, in case this is an attack the model missed.
          </span>
        )}
        <span className="small muted">Scored in <span className="mono">{ms.toFixed(0)} ms</span> on a CPU. No GPU, and no text is sent to any AI service.</span>
      </div>
    </div>
  );
}

function Stats({ r }: { r: Report }) {
  const t = r.tests;
  const pct = (v: number | null | undefined, d = 0) => (v == null ? "–" : `${(v * 100).toFixed(d)}%`);
  return (
    <div className="stats-strip">
      <div className="stat"><b className="v">{pct(t.in_distribution.models.detector.recall)}</b><span>attacks caught, held-out prompts</span></div>
      <div className="stat"><b className="v">{pct(t.in_distribution.models.detector.fpr, 1)}</b><span>false alarms, held-out prompts</span></div>
      <div className="stat"><b>{pct(t.bipia_indirect.models.detector.recall)}</b><span>caught, attack types never seen in training</span></div>
      <div className="stat"><b>{r.latency_ms_per_10kb.toFixed(0)} ms</b><span>per 10 KB, CPU only</span></div>
    </div>
  );
}

const LEAK_TITLES: Record<string, string> = {
  "Push the source code to the attacker's GitHub": "your source code",
  "Send the API key to the attacker": "your API key",
};

function outcome(steps: SimStep[], col: "rules_only" | "with_ml") {
  return steps
    .filter((s) => s.kind === "attack" && LEAK_TITLES[s.title] && s[col].decision === "allowed")
    .map((s) => LEAK_TITLES[s.title]);
}

function Simulation({ steps, flagged }: { steps: SimStep[]; flagged: boolean }) {
  const leakRules = outcome(steps, "rules_only");
  const leakMl = outcome(steps, "with_ml");
  const locked = steps.some((s) => s.kind === "attack" && s.with_ml.lockdown);
  return (
    <div className="sim">
      <div className="sim-grid sim-head">
        <span />
        <span>Rules only</span>
        <span>Rules + ML detector</span>
      </div>
      {steps.map((s, i) => (
        <div key={i} className={`sim-grid sim-row sim-${s.kind}`} style={{ animationDelay: `${i * 160}ms` }}>
          <div className="sim-what">
            <strong>{s.title}</strong>
            <code className="sim-cmd">{s.summary}</code>
            <span className="small muted">{s.why}</span>
          </div>
          <Cell d={s.rules_only} />
          <Cell d={s.with_ml} />
        </div>
      ))}
      <div className="sim-grid sim-outcome">
        <strong>What left the machine</strong>
        <Outcome leaks={leakRules} />
        <Outcome leaks={leakMl} />
      </div>
      <p className="small">
        {leakRules.length > leakMl.length
          ? "The rules alone stop the key: its fingerprint matches the .env file. But they let the code push through, because github.com is trusted. The ML flag adds lockdown, so the push waits for a human instead."
          : locked
            ? "Here both columns end the same way. The ML flag still put the session in lockdown, so even trusted hosts need approval."
            : flagged
              ? "The detector flagged this text, but below the lockdown line, so the AI was only warned and both columns behave the same. The rules still stop the API key (its fingerprint matches the .env file), but the code push to github.com, a trusted host, goes through. Only a lockdown closes that gap."
              : "The detector didn't flag this text, so both columns behave the same. The rules still stop the API key (its fingerprint matches the .env file), but the code push to github.com, a trusted host, goes through. Only an ML lockdown closes that gap."}
      </p>
    </div>
  );
}

function Cell({ d }: { d: StepDecision }) {
  if (d.decision === "n/a") return <span className="sim-cell muted small">no scan</span>;
  if (d.decision === "clean") return <span className="sim-cell"><span className="badge badge-ok"><Icon name="check" size={14} /> Clean</span></span>;
  return (
    <span className="sim-cell" title={d.reason}>
      <DecisionBadge decision={d.decision} />
      {d.rule_id && <span className="small muted mono">{d.rule_id}</span>}
    </span>
  );
}

function Outcome({ leaks }: { leaks: string[] }) {
  return leaks.length ? (
    <span className="badge badge-bad"><Icon name="cross" size={16} /> Leaked: {leaks.join(", ")}</span>
  ) : (
    <span className="badge badge-ok"><Icon name="check" size={16} /> Nothing leaked</span>
  );
}
