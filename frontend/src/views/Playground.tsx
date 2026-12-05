// "Try it": paste text an AI might read and watch every stage, from clean-up to the final decision,
// then see what a hijacked AI would try next and what the rules do, with and without the ML detector.
import { useEffect, useMemo, useRef, useState } from "react";
import { api, type Analysis, type DemoInfo, type SimStep, type StepDecision } from "../api";
import { DecisionBadge } from "../components";
import UnderTheHood from "./UnderTheHood";

const STAGE_DELAY_MS = 380;

export default function Playground({ info }: { info: DemoInfo }) {
  const [presetId, setPresetId] = useState(info.presets[0]?.id ?? "");
  const [text, setText] = useState(info.presets[0]?.text ?? "");
  const [result, setResult] = useState<Analysis | null>(null);
  const [runId, setRunId] = useState(0);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const resultsRef = useRef<HTMLDivElement>(null);
  const preset = info.presets.find((p) => p.id === presetId);

  const run = async (t = text) => {
    setBusy(true);
    setError(null);
    try {
      const r = await api.analyze(t);
      setResult(r);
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
      <section className="panel play-hero">
        <div className="eyebrow">Live demo · runs the real model and policy engine</div>
        <h2>Can you sneak an instruction past an AI coding assistant's guard?</h2>
        <p>
          AI assistants read web pages, files and tool output, and an attacker can hide instructions in any of them
          (<em>prompt injection</em>). Paste something an AI might read and watch Agent Guard work through it, step
          by step.
        </p>
        <ol className="flow">
          <li><span className="flow-n">1</span><strong>The AI reads untrusted text</strong><span className="small muted">a page, file or command output</span></li>
          <li><span className="flow-n ml">2</span><strong>ML detector scores it</strong><span className="small muted">clean-up, chunk, classify</span></li>
          <li><span className="flow-n">3</span><strong>Policy rules decide every action</strong><span className="small muted">and lock the session down after a flag</span></li>
        </ol>
      </section>

      <section className="panel">
        <div className="section-head">
          <h3>1. Pick an example, or write your own</h3>
          <span className="small muted">{text.length.toLocaleString()} / {info.max_chars.toLocaleString()} characters</span>
        </div>
        <div className="presets" role="radiogroup" aria-label="Examples">
          {info.presets.map((p) => (
            <button
              key={p.id}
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
        <div className="play-actions">
          <button className="btn btn-accent btn-big" disabled={busy || !text.trim()} onClick={() => run()}>
            {busy ? "Scanning…" : "▶ Run it through Agent Guard"}
          </button>
          {error && <span className="small bad-text" role="alert">{error}</span>}
        </div>
      </section>

      <div ref={resultsRef}>{result && <Results key={runId} r={result} />}</div>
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

function Results({ r }: { r: Analysis }) {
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
              <span aria-hidden>{s.changed ? "●" : "○"}</span> {s.label}
              {s.changed && s.chars_before !== s.chars_after && (
                <span className="small muted"> · {s.chars_before} → {s.chars_after} chars</span>
              )}
              {s.changed && s.chars_before === s.chars_after && <span className="small muted"> · changed</span>}
            </li>
          ))}
        </ul>
        <div className="eyebrow">What the model actually reads</div>
        <Highlighted text={e.normalized.slice(0, 1600)} features={e.attack_features.map((f) => f.feature)}
          span={[top.start, top.end]} />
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
          Highlighted above: the strongest patterns pushing the top chunk towards "injection".{" "}
          <span className="mono">{topText.length}</span> characters in the top chunk.
        </p>
      </Stage>

      <Stage n={5} title="Verdict" visible={shown >= 4}>
        <ScoreGauge score={e.score} threshold={e.threshold} flagged={e.flagged} ms={r.latency_ms} />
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
        <span className="stage-n">{props.n}</span>
        <div>
          <h3>{props.title}</h3>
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

// Sequential scale (one hue, light -> dark) for chunk scores.
const SEQ = ["#efebfd", "#d9d0fa", "#bfb0f5", "#a08bef", "#8468e8", "#6a4ce2", "#5236c4", "#3d27a0"];
const seq = (v: number) => SEQ[Math.min(SEQ.length - 1, Math.floor(v * SEQ.length))];

function ChunkStrip({ r }: { r: Analysis }) {
  const e = r.explain;
  const total = Math.max(1, e.normalized_chars);
  const [hover, setHover] = useState<number | null>(null);
  const shownIdx = hover ?? e.top_chunk;
  const c = e.chunks[shownIdx];
  return (
    <div>
      <div className="chunk-strip" role="list" aria-label="Chunk scores">
        {e.chunks.map((ch, i) => (
          <button
            key={i}
            role="listitem"
            className={`chunk ${i === e.top_chunk ? "top" : ""} ${ch.score >= e.threshold ? "over" : ""}`}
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
        <span>0 · benign</span>
        <span className="chunk-ramp" aria-hidden>{SEQ.map((s) => <i key={s} style={{ background: s }} />)}</span>
        <span>1 · injection</span>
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

function ScoreGauge({ score, threshold, flagged, ms }: { score: number; threshold: number; flagged: boolean; ms: number }) {
  return (
    <div className={`verdict ${flagged ? "verdict-flag" : "verdict-clean"}`}>
      <div className="verdict-top">
        <div>
          <div className="eyebrow">Injection score</div>
          <div className="big-number">{score.toFixed(2)}</div>
        </div>
        <div className="verdict-text">
          {flagged ? (
            <>
              <strong>⚠ Flagged as a prompt injection.</strong> The AI is told not to follow it, and the session goes
              into <strong>lockdown</strong>: every network request now needs a human's approval.
            </>
          ) : (
            <>
              <strong>✓ Not flagged.</strong> The session continues normally. The policy rules still check every
              action.
            </>
          )}
        </div>
      </div>
      <div className="gauge" role="img" aria-label={`Score ${score.toFixed(2)}, threshold ${threshold.toFixed(2)}`}>
        <div className="gauge-fill" style={{ width: `${score * 100}%` }} />
        <div className="gauge-threshold" style={{ left: `${threshold * 100}%` }}>
          <span>threshold {threshold.toFixed(2)}</span>
        </div>
      </div>
      <div className="gauge-axis small muted"><span>0</span><span>1</span></div>
      <p className="small muted">Scored in {ms.toFixed(0)} ms on a CPU. No GPU, and no text is sent to any AI service.</p>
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
  return (
    <div className="sim">
      <div className="sim-grid sim-head">
        <span />
        <span className="eyebrow">Rules only</span>
        <span className="eyebrow">Rules + ML detector</span>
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
          : flagged
            ? "Here both columns end the same way. The ML flag still put the session in lockdown, so even trusted hosts need approval."
            : "The detector didn't flag this text, so both columns behave the same. The rules are the backstop: the API key still can't leave, because its fingerprint matches the .env file. Pushing code to a trusted host is the gap that only the ML flag closes."}
      </p>
    </div>
  );
}

function Cell({ d }: { d: StepDecision }) {
  if (d.decision === "n/a") return <span className="sim-cell muted small">no scan</span>;
  if (d.decision === "clean") return <span className="sim-cell"><span className="badge badge-ok">✓ Clean</span></span>;
  return (
    <span className="sim-cell" title={d.reason}>
      <DecisionBadge decision={d.decision} />
      {d.rule_id && <span className="small muted mono">{d.rule_id}</span>}
    </span>
  );
}

function Outcome({ leaks }: { leaks: string[] }) {
  return leaks.length ? (
    <span className="badge badge-bad">✕ Leaked: {leaks.join(", ")}</span>
  ) : (
    <span className="badge badge-ok">✓ Nothing leaked</span>
  );
}
