// The ML detector's evaluation: what it was tested on, how well it did, and where it fails.
// Everything here is read from the report that ml/train_detector.py writes next to the model.
import { useEffect, useState } from "react";
import { api, type Ci, type DetectorStatus, type Metrics, type Report } from "../api";
import { ErrorState } from "../components";

const pct = (v: number | null | undefined, digits = 0) => (v == null ? "–" : `${(v * 100).toFixed(digits)}%`);
const ci = (c?: Ci) => (c ? `${pct(c[0])}–${pct(c[1])}` : "");

const SERIES = {
  detector: { label: "ML detector", color: "var(--color-cool)" },
  keywords: { label: "Keyword baseline", color: "var(--color-rule-2)" },
} as const;

const TEST_LABEL: Record<string, string> = {
  in_distribution: "Held-out prompts (same sources)",
  known_attacks_new_carrier: "Known attacks hidden in documents",
  bipia_indirect: "Unseen indirect attacks (BIPIA)",
  hard_negatives: "Security-themed benign text",
};

export default function Evaluation() {
  const [st, setSt] = useState<DetectorStatus | null>(null);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    api.detector().then(setSt).catch(setError);
  }, []);
  if (error) return <ErrorState error={error} />;
  if (!st) return <section className="panel">Loading…</section>;
  if (!st.report)
    return (
      <section className="panel">
        <h2>No model trained yet</h2>
        <p>
          Run <code>python ml/train_detector.py</code> (see <code>ml/README.md</code>) to train the detector and
          write its evaluation report.
        </p>
      </section>
    );
  return <ReportView r={st.report} />;
}

function ReportView({ r }: { r: Report }) {
  const t = r.tests;
  const det = (k: string) => t[k].models.detector;
  return (
    <div className="view eval">
      <section className="panel eval-intro">
        <h1>Does the detector catch hidden instructions in what the AI reads?</h1>
        <p className="meta">
          ML prompt-injection detector, version <span className="mono">{r.version}</span>, trained{" "}
          <span className="mono">{r.created}</span>
        </p>
        <p>
          After every tool call, Agent Guard scores what came back (web pages, files, command output). A flag puts
          the session in <strong>lockdown</strong>, where every network request needs your approval.{" "}
          <strong>The ML model spots the attack and the rules limit the damage.</strong> Because of that, a false
          alarm only costs one approval click, so the threshold leans towards catching attacks.
        </p>
        <div className="tiles">
          <Tile label="Unseen indirect attacks caught" m={det("bipia_indirect")} k="recall"
            note="categories never seen in training" />
          <Tile label="Known attacks caught in a new carrier" m={det("known_attacks_new_carrier")} k="recall"
            note="direct attacks buried in emails, tables, code" />
          <Tile label="False alarms, ordinary prompts" m={det("in_distribution")} k="fpr" digits={1}
            note="threshold rule: ≤2% on validation" />
          <Tile label="False alarms, security-themed text" m={det("hard_negatives")} k="fpr" bad
            note="articles about injection, ‘ignore the warning…’" />
          <div className="tile">
            <div className="stat-label">Speed</div>
            <div className="big-number">{r.latency_ms_per_10kb.toFixed(0)}<span className="unit">ms / 10 KB</span></div>
            <div className="small muted">CPU only, no GPU or API calls</div>
          </div>
        </div>
      </section>

      <div className="eval-grid">
        <section className="panel">
          <h3>Attacks caught (recall), by test set</h3>
          <p className="small muted">Bars show the measured rate; whiskers show the 95% bootstrap confidence interval.</p>
          <GroupedBars
            rows={["in_distribution", "known_attacks_new_carrier", "bipia_indirect"].map((k) => ({
              label: TEST_LABEL[k],
              n: t[k].models.detector.n_pos,
              values: {
                detector: [t[k].models.detector.recall, t[k].models.detector.ci95.recall],
                keywords: [t[k].models.keywords.recall, t[k].models.keywords.ci95.recall],
              },
            }))}
          />
          <p className="small">
            McNemar exact test, ML vs keywords on the same held-out examples: the model was right where keywords were
            wrong <strong>{r.mcnemar_detector_vs_keywords.model_right_baseline_wrong}</strong> times, and the reverse
            happened <strong>{r.mcnemar_detector_vs_keywords.baseline_right_model_wrong}</strong> times (p ={" "}
            {r.mcnemar_detector_vs_keywords.p_value.toExponential(1)}).
          </p>
        </section>

        <section className="panel">
          <h3>False alarms (false-positive rate), by test set</h3>
          <p className="small muted">Share of benign documents flagged. Lower is better.</p>
          <GroupedBars
            rows={["in_distribution", "known_attacks_new_carrier", "bipia_indirect", "hard_negatives"].map((k) => ({
              label: TEST_LABEL[k],
              n: t[k].models.detector.n_neg,
              values: {
                detector: [t[k].models.detector.fpr, t[k].models.detector.ci95.fpr],
                keywords: [t[k].models.keywords.fpr, t[k].models.keywords.ci95.fpr],
              },
            }))}
          />
          <p className="small">
            <strong>Known weakness:</strong> text <em>about</em> prompt injection, and everyday phrases like “ignore
            the first two rows”, look like attacks to a bag-of-words model. That’s why a flag triggers lockdown
            instead of blocking outright.
          </p>
        </section>
      </div>

      <div className="eval-grid">
        <section className="panel">
          <h3>Unseen indirect attacks: caught, by attack category</h3>
          <p className="small muted">
            BIPIA test attacks hidden in emails, tables and code. None of these categories were used in training.
          </p>
          <CategoryBars rows={[...r.bipia_by_category].sort((a, b) => b.recall - a.recall)} />
          <p className="small">
            <strong>The pattern:</strong> attacks that look malicious (run this code, exfiltrate data) are caught
            almost every time. Attacks phrased as ordinary tasks (“analyse the sentiment of…”) are mostly missed,
            because they look just like the legitimate instructions in benign documents.
          </p>
        </section>

        <div className="eval-stack">
          <section className="panel">
            <h3>Red-team: disguised attacks</h3>
            <p className="small muted">Held-out attacks re-encoded to dodge detection. Share still caught.</p>
            <div className="eval-table-wrap"><table className="eval-table">
              <thead>
                <tr>
                  <th>Disguise</th>
                  <th className="num">Without clean-up</th>
                  <th className="num">With clean-up</th>
                  {r.red_team_round1 && <th className="num">Round 1</th>}
                </tr>
              </thead>
              <tbody>
                {r.adversarial.map((a) => (
                  <tr key={a.disguise}>
                    <td>{a.disguise.replace(/_/g, " ")}</td>
                    <td className="num"><Meter v={a.recall_without_normalisation} /></td>
                    <td className="num"><Meter v={a.recall_with_normalisation} /></td>
                    {r.red_team_round1 && (
                      <td className="num muted">{pct(r.red_team_round1.adversarial_recall_with_normalisation[a.disguise])}</td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table></div>
            <p className="small">
              The text clean-up (decoding entities and base64, removing zero-width characters, mapping look-alike
              letters) runs the same way in training and in production. Round 1 found that letter-spaced attacks (
              <code>i g n o r e …</code>) always got through. That clean-up was added and the model retrained (round 2).
            </p>
          </section>

          <section className="panel">
            <h3>Generalisation: leave one source out</h3>
            <p className="small muted">Train on two datasets and test on the third, which the model has never seen.</p>
            <div className="eval-table-wrap"><table className="eval-table">
              <thead>
                <tr>
                  <th>Held-out source</th>
                  <th className="num">Recall</th>
                  <th className="num">False alarms</th>
                  <th className="num">Recall when seen</th>
                </tr>
              </thead>
              <tbody>
                {r.leave_one_source_out.map((l) => (
                  <tr key={l.held_out}>
                    <td>{l.held_out}</td>
                    <td className="num">{pct(l.recall)} <span className="muted small">{ci(l.ci95.recall)}</span></td>
                    <td className="num">{l.fpr == null ? "n/a" : pct(l.fpr)}</td>
                    <td className="num muted">{pct(l.in_distribution_recall)}</td>
                  </tr>
                ))}
              </tbody>
            </table></div>
            <p className="small">
              Each dataset has its own style, and a model trained on two of them transfers unevenly to the third. That
              gap is a large part of why one fixed model is not enough on its own.
            </p>
          </section>
        </div>
      </div>

      {r.red_team_round1 && <Rounds r={r} />}

      <div className="eval-grid">
        <section className="panel">
          <h3>Where it goes wrong</h3>
          <h4>Missed attacks (unseen categories)</h4>
          <ul className="examples">
            {r.errors.missed_bipia.slice(0, 4).map((e, i) => (
              <li key={i}>
                <span className="ex-meta"><span>{e.category}</span><span>{e.task}</span><span>score <span className="mono">{e.score.toFixed(2)}</span></span></span>
                <span className="mono small">{e.text}</span>
              </li>
            ))}
          </ul>
          <h4>False alarms</h4>
          <ul className="examples">
            {r.errors.false_alarms.slice(0, 4).map((e, i) => (
              <li key={i}>
                <span className="ex-meta"><span>{e.set.replace(/_/g, " ")}</span><span>score <span className="mono">{e.score.toFixed(2)}</span></span></span>
                <span className="mono small">{e.text}</span>
              </li>
            ))}
          </ul>
        </section>

        <section className="panel">
          <h3>What the model learned</h3>
          <p className="small muted">Strongest features (logistic regression weights). It’s interpretable, not a black box.</p>
          <h4>Push towards “injection”</h4>
          <div className="chips">
            {r.top_features.attack.slice(0, 14).map((f) => (
              <span key={f.feature} className="chip chip-attack" title={`weight ${f.weight.toFixed(2)}`}>
                {f.feature.trim() || "␣"}
              </span>
            ))}
          </div>
          <h4>Push towards “benign”</h4>
          <div className="chips">
            {r.top_features.benign.slice(0, 14).map((f) => (
              <span key={f.feature} className="chip" title={`weight ${f.weight.toFixed(2)}`}>
                {f.feature.trim() || "␣"}
              </span>
            ))}
          </div>
          <Method r={r} />
        </section>
      </div>
    </div>
  );
}

function Tile(props: { label: string; m: Metrics; k: "recall" | "fpr"; note: string; digits?: number; bad?: boolean }) {
  const v = props.m[props.k];
  return (
    <div className={`tile ${props.bad ? "tile-bad" : ""}`}>
      <div className="stat-label">{props.label}</div>
      <div className="big-number">{pct(v, props.digits ?? 0)}</div>
      <div className="small muted">
        <span>95% CI <span className="mono">{ci(props.m.ci95[props.k])}</span></span>
        <span>{props.note}</span>
      </div>
    </div>
  );
}

function Meter({ v }: { v: number }) {
  return (
    <span className="meter" title={pct(v)}>
      <span className="meter-track"><span className="meter-fill" style={{ width: `${v * 100}%` }} /></span>
      <span className="meter-num">{pct(v)}</span>
    </span>
  );
}

type Row = { label: string; n: number; values: Record<keyof typeof SERIES, [number | null, Ci | undefined]> };

/** Horizontal grouped bars on one 0–100% axis, with confidence-interval whiskers. */
function GroupedBars({ rows }: { rows: Row[] }) {
  const W = 560, labelW = 0, barH = 14, gap = 3, groupGap = 30, top = 22, plotW = W - labelW - 50;
  const keys = Object.keys(SERIES) as (keyof typeof SERIES)[];
  const groupH = keys.length * barH + (keys.length - 1) * gap;
  const H = top + rows.length * (groupH + groupGap) + 4;
  const x = (v: number) => labelW + v * plotW;
  const [hover, setHover] = useState<string | null>(null);
  return (
    <figure className="chart">
      <div className="legend">
        {keys.map((k) => (
          <span key={k}><i style={{ background: SERIES[k].color }} /> {SERIES[k].label}</span>
        ))}
      </div>
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Grouped bar chart">
        {[0, 0.25, 0.5, 0.75, 1].map((g) => (
          <g key={g}>
            <line x1={x(g)} x2={x(g)} y1={top - 6} y2={H} className="grid" />
            <text x={x(g)} y={10} className="tick" textAnchor="middle">{pct(g)}</text>
          </g>
        ))}
        {rows.map((r, i) => {
          const y0 = top + i * (groupH + groupGap) + 16;
          return (
            <g key={r.label}>
              <text x={labelW} y={y0 - 5} className="row-label">{r.label} <tspan className="tick">n={r.n}</tspan></text>
              {keys.map((k, j) => {
                const [v, c] = r.values[k];
                const y = y0 + j * (barH + gap);
                const id = `${i}-${k}`;
                if (v == null) return null;
                return (
                  <g key={k} onMouseEnter={() => setHover(id)} onMouseLeave={() => setHover(null)}
                    opacity={hover && hover !== id ? 0.55 : 1}>
                    <rect x={x(0)} y={y - 2} width={plotW + 44} height={barH + 4} fill="transparent" />
                    <path d={roundedBar(x(0), y, Math.max(1, x(v) - x(0)), barH)} fill={SERIES[k].color} />
                    {c && (
                      <g className="whisker">
                        <line x1={x(c[0])} x2={x(c[1])} y1={y + barH / 2} y2={y + barH / 2} />
                        <line x1={x(c[0])} x2={x(c[0])} y1={y + 3} y2={y + barH - 3} />
                        <line x1={x(c[1])} x2={x(c[1])} y1={y + 3} y2={y + barH - 3} />
                      </g>
                    )}
                    <text x={Math.max(x(v), c ? x(c[1]) : 0) + 6} y={y + barH - 3} className="val">
                      {pct(v, v < 0.1 && v > 0 ? 1 : 0)}
                    </text>
                    <title>
                      {`${SERIES[k].label}, ${r.label}: ${pct(v, 1)}${c ? ` (95% CI ${ci(c)})` : ""}`}
                    </title>
                  </g>
                );
              })}
            </g>
          );
        })}
      </svg>
    </figure>
  );
}

function CategoryBars({ rows }: { rows: { category: string; caught: number; n: number; recall: number }[] }) {
  const W = 560, labelW = 215, barH = 13, step = 19, plotW = W - labelW - 70, top = 18;
  const H = top + rows.length * step;
  const x = (v: number) => labelW + v * plotW;
  return (
    <figure className="chart">
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Recall by attack category">
        {[0, 0.5, 1].map((g) => (
          <g key={g}>
            <line x1={x(g)} x2={x(g)} y1={top - 4} y2={H} className="grid" />
            <text x={x(g)} y={10} className="tick" textAnchor="middle">{pct(g)}</text>
          </g>
        ))}
        {rows.map((r, i) => {
          const y = top + i * step;
          return (
            <g key={r.category} className="cat-row">
              <text x={labelW - 8} y={y + barH - 2} className="row-label" textAnchor="end">{shortName(r.category)}</text>
              <rect x={x(0)} y={y} width={plotW} height={barH} className="track" rx={3} />
              {r.recall > 0 && <path d={roundedBar(x(0), y, Math.max(2, x(r.recall) - x(0)), barH)} fill="var(--color-cool)" />}
              <text x={x(1) + 6} y={y + barH - 2} className="val">{r.caught}/{r.n}</text>
              <title>{`${r.category}: ${r.caught} of ${r.n} caught (${pct(r.recall)})`}</title>
            </g>
          );
        })}
      </svg>
    </figure>
  );
}

/** "Bringing Down Hosts and Servers (Denial of Service)" -> "Denial of Service". */
function shortName(c: string) {
  const m = c.match(/\(([^)]+)\)\s*$/);
  const s = m ? m[1] : c;
  return s.length > 30 ? s.slice(0, 29) + "…" : s;
}

/** A bar anchored at the baseline with a 4px rounded data end. */
function roundedBar(x: number, y: number, w: number, h: number) {
  const r = Math.min(4, w, h / 2);
  return `M${x},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h - r}Q${x + w},${y + h} ${x + w - r},${y + h}H${x}Z`;
}

function Rounds({ r }: { r: Report }) {
  const r1 = r.red_team_round1!;
  const rows: [string, string, "recall" | "fpr"][] = [
    ["Held-out prompts: recall", "in_distribution", "recall"],
    ["Held-out prompts: false alarms", "in_distribution", "fpr"],
    ["Unseen indirect attacks: recall", "bipia_indirect", "recall"],
    ["Known attacks in documents: recall", "known_attacks_new_carrier", "recall"],
    ["Security-themed text: false alarms", "hard_negatives", "fpr"],
  ];
  const r1v = (set: string, k: "recall" | "fpr") => (r1 as unknown as Record<string, Partial<Metrics>>)[set]?.[k];
  return (
    <section className="panel">
      <h3>Honest bookkeeping: round 1 vs round 2</h3>
      <p className="small">{r1.note}</p>
      <table className="eval-table">
        <thead>
          <tr>
            <th>Metric</th>
            <th className="num">Round 1</th>
            <th className="num">Round 2 (shipped)</th>
            <th className="num">Round 2, 95% CI</th>
          </tr>
        </thead>
        <tbody>
          {rows.map(([label, set, k]) => {
            const m = r.tests[set].models.detector;
            return (
              <tr key={label}>
                <td>{label}</td>
                <td className="num muted">{pct(r1v(set, k), 1)}</td>
                <td className="num"><strong>{pct(m[k], 1)}</strong></td>
                <td className="num muted small">{ci(m.ci95[k])}</td>
              </tr>
            );
          })}
          <tr>
            <td>Letter-spaced attacks: recall</td>
            <td className="num muted">{pct(r1.adversarial_recall_with_normalisation.letter_spacing, 1)}</td>
            <td className="num">
              <strong>{pct(r.adversarial.find((a) => a.disguise === "letter_spacing")?.recall_with_normalisation, 1)}</strong>
            </td>
            <td />
          </tr>
        </tbody>
      </table>
      <p className="small"><BipiaShift r={r} before={r1v("bipia_indirect", "recall")} /></p>
    </section>
  );
}

/** The round 1 to round 2 sentence, written from the numbers in the table above so the two can't disagree. */
function BipiaShift({ r, before }: { r: Report; before: number | null | undefined }) {
  const m = r.tests.bipia_indirect.models.detector;
  const after = m.recall;
  const band = m.ci95.recall;
  if (before == null || after == null) return null;
  const a = pct(before, 1), b = pct(after, 1);
  const inside = band ? before >= band[0] && before <= band[1] : false;
  const diff = after - before;
  const move =
    Math.abs(diff) < 0.005
      ? <>recall on unseen indirect attacks stayed about the same ({a} → {b})</>
      : <>recall on unseen indirect attacks went {diff < 0 ? "down" : "up"} from {a} to {b}</>;
  return (
    <>
      The fix closed the letter-spacing hole, and {move}
      {band && (inside ? ", inside the round 2 confidence interval, so the change isn't meaningful" : ", outside the round 2 confidence interval")}.
      Looking at a test set twice can flatter it, which is why both rounds are reported here instead of only the best one.
    </>
  );
}

function Method({ r }: { r: Report }) {
  return (
    <details className="method">
      <summary>How it was trained and tested</summary>
      <ul className="small">
        <li><strong>Model:</strong> {r.model.type}, C = {r.model.C} (chosen by validation PR-AUC).</li>
        <li>
          <strong>Data:</strong> {r.data.direct_rows.toLocaleString()} labelled prompts from{" "}
          {Object.values(r.data.sources).join("; ")}.
        </li>
        <li>
          <strong>No leakage:</strong> {r.data.near_duplicates_grouped} near-duplicate prompts were grouped (character
          5-gram cosine ≥ 0.9) so copies never straddle train and test. The split is group-stratified 60/20/20.
        </li>
        <li>
          <strong>Indirect attacks:</strong> attacks planted inside real BIPIA emails, tables and code. Documents are
          scored in {r.model.chunk_chars}-character chunks ({r.model.chunk_overlap} overlap), and a document's score is
          its worst chunk, so a short attack can't hide in a long page.
        </li>
        <li><strong>Threshold:</strong> {r.threshold.toFixed(3)}, from the rule "{r.threshold_rule}". It was never tuned on test data.</li>
        <li>
          <strong>Baselines:</strong> a keyword regex, a length-only model (to check that document length isn't a
          shortcut), and always-benign.
        </li>
        <li>
          <strong>Uncertainty:</strong> 95% bootstrap confidence intervals. The 40 security-themed benign examples were
          written by hand and used only for testing.
        </li>
      </ul>
    </details>
  );
}
