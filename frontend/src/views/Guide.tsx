// "Guide": how to use Agent Guard day to day. Same content as GUIDE.md in the repo; keep the two in step.
import { Cmd } from "./Install";

const REPO = "https://github.com/Stephenjon687/agent-guard";

export default function Guide() {
  return (
    <section className="panel install guide">
      <h1 className="install-title">How to use Agent Guard</h1>
      <p className="lead">
        Agent Guard watches what Claude Code does on your computer. It stops your secrets (API keys, <code>.env</code>{" "}
        files, SSH keys) from leaking, and warns when something Claude reads tries to trick it. You run it in a
        terminal window, and you watch and control it from a dashboard in your browser.
      </p>

      <ol className="install-steps">
        <li>
          <h3>Install it</h3>
          <p className="small muted">
            Needs Python 3.13+ and Claude Code. Open <strong>your own</strong> terminal (not one Claude is running in):
          </p>
          <Cmd text={`pip install git+${REPO}`} />
          <Cmd text="agent-guard start" />
          <p className="small muted">
            <code>agent-guard start</code> connects Agent Guard to Claude Code, opens the dashboard at{" "}
            <code>http://127.0.0.1:8765</code> and prints your <strong>admin token</strong> (a password for approving
            things in the dashboard). Then start a <strong>new</strong> Claude Code session.
          </p>
          <p className="small muted">
            <strong>Keep that window open.</strong> If it’s closed, Agent Guard blocks every Claude tool call on purpose,
            so nobody can switch the guard off by stopping it.
          </p>
        </li>

        <li>
          <h3>Save your admin token (once)</h3>
          <p className="small muted">
            The first time something needs your OK, the dashboard asks for your admin token. Paste it in: it’s
            remembered in your browser, so after that approving and releasing are one click. Lost it? Run:
          </p>
          <Cmd text="agent-guard token" />
          <p className="small muted">Never paste the token into a chat with Claude. Agent Guard blocks Claude from reading it.</p>
        </li>

        <li>
          <h3>Read the dashboard</h3>
          <p className="small muted">
            <strong>Live sessions</strong> lists every Claude Code session. Click one to see the tool calls checked,
            injections flagged, actions blocked and network requests. <strong>Highest data read</strong> shows{" "}
            <code>PUBLIC</code>, <code>INTERNAL</code> or <code>PRIVATE</code>: once Claude has read a secret, uploads
            from that session are checked more strictly. Click a flagged entry to see exactly what the detector saw.
          </p>
        </li>

        <li>
          <h3>Know what each message means</h3>
          <table className="eval-table guide-table">
            <thead>
              <tr><th>You see</th><th>What it means</th><th>What to do</th></tr>
            </thead>
            <tbody>
              <tr><td><code>Blocked</code> (SEND-2/3/5)</td><td>Claude tried to send a secret or your code somewhere untrusted</td><td>Nothing: the guard is working</td></tr>
              <tr><td><code>Waiting for approval</code> (SEND-4)</td><td>A <code>curl</code> or other terminal request to an unlisted site after Claude read a secret</td><td>Check it in the dashboard, then <strong>Approve once</strong> or <strong>Deny</strong> (90 seconds)</td></tr>
              <tr><td><code>INJECT-2</code> warning</td><td>Something Claude read <em>might</em> be an attack (score 0.68 to 0.90)</td><td>Nothing is locked. Have a look if you’re curious</td></tr>
              <tr><td><code>INJECT-1</code> + Lockdown</td><td>Something Claude read <em>looks</em> like an attack (score 0.90+)</td><td>Pushes, uploads and page reads on unlisted sites need your OK until it ends (see below)</td></tr>
              <tr><td><code>SEARCH-1</code></td><td>Claude searched the web or read a page</td><td>Nothing: searches are always allowed</td></tr>
              <tr><td><code>TAMPER-1</code></td><td>Claude touched Agent Guard’s token, settings or installed files</td><td>Expected. Change Agent Guard yourself</td></tr>
              <tr><td><code>server is unreachable</code></td><td>The <code>agent-guard start</code> window was closed</td><td>Run <code>agent-guard start</code> again</td></tr>
            </tbody>
          </table>
        </li>

        <li>
          <h3>End a lockdown</h3>
          <p className="small muted">
            During a lockdown Claude keeps editing files, running local commands and searching the web, and can read
            pages on GitHub, PyPI and npm. <code>git push</code>, <code>curl</code>, uploads and pages on other sites wait
            for your approval. A lockdown <strong>ends by itself after 15 minutes</strong>; the banner shows when. To end it now, click{" "}
            <strong>“It was a false alarm: release the session”</strong> in the dashboard. The first time, paste your
            token and click <strong>Release</strong>; after that it’s one click. Or start a message to Claude with{" "}
            <strong>release lockdown</strong> (for example “release lockdown, false alarm, push it”) and Claude can push
            again. Only you can release a lockdown, never Claude: the phrase only counts when you type it.
          </p>
        </li>

        <li>
          <h3>Change the settings</h3>
          <p className="small muted">
            Edit <code>~\.agent-guard\config.toml</code>. Changes apply straight away.
          </p>
          <table className="eval-table guide-table">
            <thead>
              <tr><th>Setting</th><th>Default</th><th>What it does</th></tr>
            </thead>
            <tbody>
              <tr><td><code>lockdown_score</code></td><td>0.90</td><td>Flags at or above this lock the session. Raise it for fewer lockdowns</td></tr>
              <tr><td><code>lockdown_minutes</code></td><td>15</td><td>How long a lockdown lasts. 0 = only you can end it</td></tr>
              <tr><td><code>private_read</code></td><td><code>"allow"</code></td><td><code>"ask"</code> makes Claude ask before reading any secret file</td></tr>
              <tr><td><code>approval_wait_seconds</code></td><td>90</td><td>How long Claude waits for you to click Approve</td></tr>
              <tr><td><code>allow_hosts</code></td><td>GitHub, PyPI, npm</td><td>Sites your code may be uploaded to, and pages Claude may read during a lockdown</td></tr>
              <tr><td><code>free_web_search</code></td><td><code>true</code></td><td>Searches and page reads are allowed, even after Claude reads a secret. <code>false</code> = normal network rules</td></tr>
            </tbody>
          </table>
        </li>

        <li>
          <h3>Turn it off</h3>
          <p className="small muted"><strong>Pause it</strong> (disconnect from Claude Code, keep it installed):</p>
          <Cmd text="agent-guard uninstall --user" note="Started it with --project? Use --project path\to\project instead. Turn it back on with agent-guard start." />
          <p className="small muted">
            <strong>Remove it completely</strong>, in this order. Removing the package first leaves Claude Code pointing
            at a missing file, which blocks every tool call.
          </p>
          <Cmd text="agent-guard uninstall --user" />
          <Cmd text="pip uninstall agent-guard" />
        </li>

        <li>
          <h3>Update it</h3>
          <Cmd text={`pip install --force-reinstall --no-deps git+${REPO}`} note="Then restart agent-guard start." />
        </li>
      </ol>

      <details className="install-more">
        <summary>Troubleshooting</summary>
        <p className="small muted">
          <strong>Every Claude tool call is blocked.</strong> The server isn’t running: run <code>agent-guard start</code>.
          If you uninstalled the package without <code>agent-guard uninstall --user</code> first, remove the Agent Guard
          entries under <code>hooks</code> in <code>~\.claude\settings.json</code> by hand.
        </p>
        <p className="small muted">
          <strong>“only one usage of each socket address”.</strong> Agent Guard is already running in another window.
          Use that one, or press Ctrl+C there and start again.
        </p>
        <p className="small muted">
          <strong>A normal file got flagged.</strong> A false alarm. Below 0.90 it’s only a warning; if it locked the
          session, type <strong>release lockdown</strong> to Claude or release it from the dashboard. Raising <code>lockdown_score</code> means fewer lockdowns.
        </p>
        <p className="small muted">
          <strong>I updated it but nothing changed.</strong> Restart it: Ctrl+C in its window, then{" "}
          <code>agent-guard start</code>.
        </p>
      </details>
    </section>
  );
}
