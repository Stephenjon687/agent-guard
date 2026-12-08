// "Install": how to get the real tool onto your own computer. Links come from the server's repo URL
// (AGENT_GUARD_REPO_URL), so the page always points at the right GitHub repository.
import { useState } from "react";

/** "https://github.com/me/agent-guard(.git)(/)" → that URL without the suffixes, or null if it isn't a repo. */
function repoOf(url: string | null | undefined): string | null {
  if (!url) return null;
  const clean = url.trim().replace(/\/+$/, "").replace(/\.git$/, "");
  return /^https:\/\/github\.com\/[^/]+\/[^/]+$/.test(clean) ? clean : null;
}

export function Cmd({ text, note }: { text: string; note?: string }) {
  const [copied, setCopied] = useState(false);
  const copy = () => {
    navigator.clipboard?.writeText(text).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    });
  };
  return (
    <div className="cmd">
      <code>
        <span className="cmd-prompt" aria-hidden>&gt;</span> {text}
      </code>
      <button className="btn btn-small cmd-copy" onClick={copy} aria-label={`Copy: ${text}`}>
        {copied ? "✓ Copied" : "Copy"}
      </button>
      {note && <div className="small muted cmd-note">{note}</div>}
    </div>
  );
}

const DEFAULT_REPO = "https://github.com/Stephenjon687/agent-guard";

export default function Install({ repoUrl }: { repoUrl?: string | null }) {
  const repo = repoOf(repoUrl) ?? DEFAULT_REPO;
  const shown = repo;
  const zip = `${repo}/archive/refs/heads/main.zip`;
  return (
    <section className="panel install">
      <div className="eyebrow">Free and open source · runs on your own computer</div>
      <h1 className="grad-text install-title">Put Agent Guard in front of your Claude Code</h1>
      <p className="lead">
        Two commands. Your files, secrets and the ML model all stay on your machine: nothing is sent to this
        website or anywhere else.
      </p>

      <div className="install-ctas">
        {zip ? (
          <a className="btn btn-accent" href={zip}>⬇ Download (.zip)</a>
        ) : (
          <span className="btn btn-accent disabled" aria-disabled>⬇ Download (.zip)</span>
        )}
        {repo && (
          <a className="btn btn-ghost" href={repo} target="_blank" rel="noreferrer">View the code on GitHub ↗</a>
        )}
      </div>
      <div className="req">
        <span className="chip">Needs Python 3.13+</span>
        <span className="chip">Needs Claude Code</span>
      </div>

      <ol className="install-steps">
        <li>
          <h3>Install it</h3>
          <Cmd text={`pip install git+${shown}`} />
          <p className="small muted">
            Or, from the downloaded .zip: unzip it, open a terminal in the folder and run <code>pip install .</code>
          </p>
        </li>
        <li>
          <h3>Turn it on</h3>
          <Cmd text="agent-guard start" />
          <p className="small muted">
            Connects Claude Code, opens your dashboard at <code>http://127.0.0.1:8765</code> and prints the admin
            token you paste there to approve requests. Run it in your own terminal, not through the AI, and keep the
            window open while you work: while it's closed, Claude Code's actions are blocked.
          </p>
        </li>
        <li>
          <h3>Use Claude Code as normal</h3>
          <p className="small muted">
            Start a new Claude Code session. Every tool call shows up on your dashboard: safe ones run, risky ones
            wait for your approval, and secrets are stopped before they leave.
          </p>
        </li>
      </ol>

      <details className="install-more">
        <summary>More options</summary>
        <Cmd text="agent-guard start --project path\to\your\project" note="Only protect one project instead of every session." />
        <Cmd text="agent-guard uninstall --user" note="Remove Agent Guard from Claude Code." />
      </details>
    </section>
  );
}
