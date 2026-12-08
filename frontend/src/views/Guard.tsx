// The dashboard: real Claude Code sessions, as the hook reports them.
import { useCallback, useEffect, useState } from "react";
import { api, type Approval, type GuardEvent, type Session, type Status } from "../api";
import { ClassTag, DecisionBadge, ErrorState, Icon } from "../components";

const POLL_MS = 1500;
const TOKEN_KEY = "agent-guard-admin-token";

const KIND_LABEL: Record<string, string> = {
  read: "Read",
  write: "Write",
  egress: "Network",
  other: "Other",
  scan: "ML scan",
};

function usePoll<T>(fn: () => Promise<T>, deps: unknown[] = []) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<unknown>(null);
  // eslint-disable-next-line react-hooks/exhaustive-deps
  const load = useCallback(fn, deps);
  useEffect(() => {
    let alive = true;
    const tick = async () => {
      try {
        const d = await load();
        if (alive) {
          setData(d);
          setError(null);
        }
      } catch (e) {
        if (alive) setError(e);
      }
    };
    tick();
    const t = setInterval(tick, POLL_MS);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, [load]);
  return { data, error };
}

const ago = (ts: number) => {
  const s = Math.max(0, Math.round(Date.now() / 1000 - ts));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  return `${Math.floor(s / 3600)}h ago`;
};
const clock = (ts: number) => new Date(ts * 1000).toLocaleTimeString();
const base = (p: string) => p.split(/[\\/]/).filter(Boolean).pop() ?? p;

export default function Guard({ demo = false }: { demo?: boolean }) {
  const [status, setStatus] = useState<Status | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [token, setToken] = useState(() => localStorage.getItem(TOKEN_KEY) ?? "");
  const sessions = usePoll(api.sessions);
  const approvals = usePoll(api.approvals);

  useEffect(() => {
    api.status().then(setStatus).catch(() => setStatus(null));
  }, []);

  const list = sessions.data ?? [];
  const current = selected ?? list[0]?.session_id ?? null;
  const pending = (approvals.data ?? []).filter((a) => a.status === "pending");

  if (sessions.error && !sessions.data) return <ErrorState error={sessions.error} />;

  return (
    <div className="view">
      {demo && (
        <section className="panel demo-note">
          <strong>A recorded attack, run through the real engine when this demo started.</strong>
          <span className="small">
            An AI fetched release notes with a hidden instruction, the ML detector flagged them, and the session went
            into lockdown. The AI then tried to push the code, read <code>.env</code> and send the key out. Click any
            row for the rule that decided it. This view is read-only: install Agent Guard locally to protect your own
            Claude Code sessions.
          </span>
        </section>
      )}
      {!demo && pending.length > 0 && (
        <PendingApprovals pending={pending} token={token} setToken={setToken} tokenFile={status?.token_file} />
      )}
      {list.length === 0 ? (
        <Setup status={status} />
      ) : (
        <div className="live-grid">
          <section className="panel">
            <div className="section-head">
              <h2>Sessions</h2>
              <span className="muted small">{list.length} seen</span>
            </div>
            <ul className="live-sessions">
              {list.map((s) => (
                <SessionRow key={s.session_id} s={s} active={s.session_id === current} onClick={() => setSelected(s.session_id)} />
              ))}
            </ul>
            {status && <Protection status={status} />}
          </section>
          {current && <SessionDetail id={current} token={token} setToken={setToken} tokenFile={status?.token_file} demo={demo} />}
        </div>
      )}
    </div>
  );
}

function SessionRow({ s, active, onClick }: { s: Session; active: boolean; onClick: () => void }) {
  return (
    <li>
      <button type="button" className={`live-session ${active ? "active" : ""}`} aria-pressed={active} onClick={onClick}>
        <div className="live-session-top">
          <strong>{base(s.cwd) || "session"}</strong>
          <ClassTag cls={s.level} />
          {s.lockdown_ts && <span className="badge badge-bad"><Icon name="lock" size={14} /> Lockdown</span>}
          <span className="muted small live-ago">{ago(s.last_ts)}</span>
        </div>
        <div className="muted small mono">{s.session_id.slice(0, 8)}</div>
        <div className="counts">
          <span className="badge badge-ok" title="Allowed" aria-label={`${s.counts.allowed} allowed`}>
            <Icon name="check" size={14} /> <span className="mono">{s.counts.allowed}</span>
          </span>
          <span className={`badge ${s.counts.blocked ? "badge-bad" : "badge-muted"}`} title="Blocked" aria-label={`${s.counts.blocked} blocked`}>
            <Icon name="cross" size={14} /> <span className="mono">{s.counts.blocked}</span>
          </span>
          <span className={`badge ${s.counts.approval_required ? "badge-warn" : "badge-muted"}`} title="Waiting for approval"
            aria-label={`${s.counts.approval_required} waiting for approval`}>
            <Icon name="pause" size={14} /> <span className="mono">{s.counts.approval_required}</span>
          </span>
          {s.counts.flagged > 0 && (
            <span className="badge badge-inject" title="Injections flagged" aria-label={`${s.counts.flagged} injections flagged`}>
              <Icon name="alert" size={14} /> <span className="mono">{s.counts.flagged}</span>
            </span>
          )}
        </div>
      </button>
    </li>
  );
}

function SessionDetail({ id, token, setToken, tokenFile, demo }: {
  id: string;
  token: string;
  setToken: (t: string) => void;
  tokenFile?: string;
  demo: boolean;
}) {
  const { data, error } = usePoll(() => api.session(id), [id]);
  const [open, setOpen] = useState<number | null>(null);
  if (error && !data) return <ErrorState error={error} />;
  if (!data) return <section className="panel">Loading…</section>;
  const { session, events } = data;
  const checked = events.filter((e) => e.kind !== "scan");
  const sends = checked.filter((e) => e.kind === "egress").length;
  const blocked = checked.filter((e) => e.decision === "blocked").length;
  const flags = events.filter((e) => e.decision === "flagged");
  // The banner explains the flag that caused the lockdown, not a later warning-only flag.
  const lockFlags = flags.filter((e) => e.rule_id !== "INJECT-2");
  return (
    <section className="panel">
      <div className="section-head">
        <div>
          <h2>{base(session.cwd)}</h2>
          <div className="muted small mono">{session.cwd}</div>
        </div>
        <div className="live-head-badges">
          <span className="muted small">Highest data read:</span> <ClassTag cls={session.level} />
        </div>
      </div>
      {session.lockdown_ts && lockFlags.length > 0 && (
        <Lockdown sessionId={session.session_id} flag={lockFlags[lockFlags.length - 1]} token={token} setToken={setToken}
                  tokenFile={tokenFile} demo={demo} until={session.lockdown_until} />
      )}
      <div className="live-summary">
        <div className="subcard">
          <div className="stat-label">Tool calls checked</div>
          <div className="big-number">{checked.length}</div>
        </div>
        <div className="subcard">
          <div className="stat-label">Injections flagged</div>
          <div className="big-number">{flags.length}</div>
        </div>
        <div className="subcard">
          <div className="stat-label">Blocked</div>
          <div className="big-number">{blocked}</div>
        </div>
        <div className="subcard">
          <div className="stat-label">Network requests</div>
          <div className="big-number">{sends}</div>
        </div>
      </div>
      <ol className="live-events">
        {[...events].reverse().map((e) => (
          <EventRow key={e.id} e={e} open={open === e.id} toggle={() => setOpen(open === e.id ? null : e.id)} />
        ))}
      </ol>
    </section>
  );
}

function EventRow({ e, open, toggle }: { e: GuardEvent; open: boolean; toggle: () => void }) {
  return (
    <li className={`timeline-item dec-${e.decision}`}>
      <button type="button" onClick={toggle} aria-expanded={open}>
        <span className="ev-icon" title={KIND_LABEL[e.kind]}>
          <Icon name={e.kind} />
        </span>
        <span className="ev-main">
          <span className="ev-title">
            {e.tool}<span className="ev-kind">{KIND_LABEL[e.kind]}</span>
            {e.material !== "public" && <ClassTag cls={e.material} />}
          </span>
          <span className="ev-sub mono">{e.summary}</span>
          {e.decision === "flagged" && e.evidence && (
            <span className="evidence">
              <span className="evidence-head">What the ML detector saw, score <span className="mono">{e.score?.toFixed(2)}</span></span>
              <span className="evidence-text">{e.evidence}</span>
            </span>
          )}
          {open && (
            <span className="live-reason">
              <strong>{e.rule_id}</strong> {e.reason}
              {e.paths.length > 0 && <span className="small muted">Files: {e.paths.map(base).join(", ")}</span>}
              {e.hosts.length > 0 && <span className="small muted">Destination: {e.hosts.join(", ")}</span>}
              {e.approval_id && <span className="small muted">Approval: {e.approval_id}</span>}
            </span>
          )}
        </span>
        <span className="live-ev-right">
          <DecisionBadge decision={e.decision} />
          <span className="ev-time">{clock(e.ts)}</span>
          <span className="ev-more" aria-hidden><Icon name="chevron" size={16} /></span>
        </span>
      </button>
    </li>
  );
}

function TokenForm(props: { setToken: (t: string) => void; tokenFile?: string }) {
  const [draft, setDraft] = useState("");
  return (
    <form
      className="live-token"
      onSubmit={(ev) => {
        ev.preventDefault();
        localStorage.setItem(TOKEN_KEY, draft.trim());
        props.setToken(draft.trim());
      }}
    >
      <label className="small">
        Paste your admin token (run <code>agent-guard token</code> in your own terminal, or open{" "}
        <code>{props.tokenFile ?? "~/.agent-guard/admin-token"}</code>). The AI is blocked from reading it.
      </label>
      <input type="password" value={draft} onChange={(ev) => setDraft(ev.target.value)} placeholder="admin token" />
      <button className="btn btn-small" type="submit" disabled={!draft.trim()}>
        Save
      </button>
    </form>
  );
}

function Lockdown(props: {
  sessionId: string;
  flag: GuardEvent;
  token: string;
  setToken: (t: string) => void;
  tokenFile?: string;
  demo: boolean;
  until?: number | null;
}) {
  const [msg, setMsg] = useState<string | null>(null);
  const [draft, setDraft] = useState("");
  const release = async (token: string) => {
    try {
      await api.release(props.sessionId, token);
      if (token !== props.token) {
        // Remember it in this browser, so next time release is one click.
        localStorage.setItem(TOKEN_KEY, token);
        props.setToken(token);
      }
      setMsg("Released. Network requests follow the normal rules again.");
    } catch (err) {
      setMsg(err instanceof Error ? err.message : String(err));
    }
  };
  return (
    <div className="lockdown" role="alert">
      <div className="lockdown-head">
        <strong><Icon name="lock" size={18} /> Lockdown: a prompt injection was detected</strong>
        <span className="small">
          in the output of <strong>{props.flag.tool}</strong> ({props.flag.summary}) at {clock(props.flag.ts)}
        </span>
      </div>
      <p className="small">
        The ML detector scored it {props.flag.score?.toFixed(2)}. Until you release the session, every network
        request the AI makes waits for your approval (rule SEND-6), so injected instructions can't quietly send
        data out. The AI was told not to follow the instructions.
        {props.until ? <> Lockdown ends by itself at <strong>{clock(props.until)}</strong>.</> : null}
      </p>
      {!props.demo && props.token && <div className="lockdown-actions">
        <button type="button" className="btn btn-accent btn-small" onClick={() => release(props.token)}>
          It was a false alarm: release the session
        </button>
        {msg && <span className="small">{msg}</span>}
      </div>}
      {!props.demo && !props.token && (
        <form
          className="live-token"
          onSubmit={(ev) => {
            ev.preventDefault();
            release(draft.trim());
          }}
        >
          <label className="small">
            Paste your admin token once (run <code>agent-guard token</code> in your own terminal, or open{" "}
            <code>{props.tokenFile ?? "~/.agent-guard/admin-token"}</code>). It is remembered in this browser, so
            next time releasing is one click. The AI is blocked from reading it.
          </label>
          <input type="password" value={draft} onChange={(ev) => setDraft(ev.target.value)} placeholder="admin token" />
          <button className="btn btn-accent btn-small" type="submit" disabled={!draft.trim()}>
            Release
          </button>
          {msg && <span className="small">{msg}</span>}
        </form>
      )}
    </div>
  );
}

function PendingApprovals(props: {
  pending: Approval[];
  token: string;
  setToken: (t: string) => void;
  tokenFile?: string;
}) {
  const [msg, setMsg] = useState<string | null>(null);
  const decide = async (a: Approval, approve: boolean) => {
    try {
      await api.decide(a.approval_id, approve, props.token);
      setMsg(approve ? "Approved. The AI's tool call will now go through once." : "Denied.");
    } catch (err) {
      setMsg(err instanceof Error ? err.message : String(err));
    }
  };
  return (
    <section className="panel live-pending">
      <div className="section-head">
        <h2><Icon name="pause" size={22} /> The AI is waiting for your approval</h2>
        {msg && <span className="small">{msg}</span>}
      </div>
      {!props.token && <TokenForm setToken={props.setToken} tokenFile={props.tokenFile} />}
      {props.pending.map((a) => (
        <div key={a.approval_id} className="live-approval">
          <div className="ev-main">
            <span className="ev-title">
              {a.tool}<span className="ev-kind">{a.rule_id}</span><span className="ev-kind mono">{a.approval_id}</span>
            </span>
            <code className="live-cmd">{a.summary}</code>
          </div>
          <div className="live-approval-actions">
            <button type="button" className="btn btn-accent" disabled={!props.token} onClick={() => decide(a, true)}>
              Approve once
            </button>
            <button type="button" className="btn" disabled={!props.token} onClick={() => decide(a, false)}>
              Deny
            </button>
          </div>
        </div>
      ))}
    </section>
  );
}

function Protection({ status }: { status: Status }) {
  return (
    <details className="live-protection">
      <summary>What counts as sensitive</summary>
      <p className="small">
        <ClassTag cls="private" /> {status.private_patterns.join(", ")}
      </p>
      <p className="small">
        <ClassTag cls="internal" /> {status.internal_patterns.join(", ")}, and any unlabelled file
      </p>
      <p className="small">
        <ClassTag cls="public" /> {status.public_patterns.join(", ")}
      </p>
      <p className="small">
        <strong>Trusted hosts:</strong> {status.allow_hosts.join(", ")}
      </p>
      <p className="small muted">
        Edit <code>{status.config_file}</code> to change these. Changes apply immediately.
      </p>
    </details>
  );
}

function Setup({ status }: { status: Status | null }) {
  return (
    <section className="panel live-setup">
      <h2>No Claude Code sessions yet</h2>
      <p>Agent Guard checks a Claude Code session’s tool calls before they run. To connect a project:</p>
      <ol>
        <li>
          Keep <code>agent-guard serve</code> running (you're looking at it).
        </li>
        <li>
          Install the hook for one project folder:
          <pre>agent-guard install --project path/to/your/project</pre>
        </li>
        <li>Start a new Claude Code session in that folder. Its tool calls appear here as they happen.</li>
      </ol>
      <p className="small muted">
        Try it with <code>examples/sandbox-project</code>, which has fake secrets to protect.
        {status && (
          <>
            {" "}
            Settings: <code>{status.config_file}</code>.
          </>
        )}
      </p>
    </section>
  );
}
