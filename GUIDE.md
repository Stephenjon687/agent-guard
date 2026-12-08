# Agent Guard: user guide

Agent Guard watches what Claude Code does on your computer. It stops your secrets (API keys, `.env` files,
SSH keys) from leaking, and warns when something Claude reads tries to trick it.

You run it in a terminal window, and you watch and control it from a dashboard in your browser.

---

## 1. Install it

You need Python 3.13 or newer and Claude Code.

Open **your own** terminal (not one Claude is running in) and run:

```powershell
pip install git+https://github.com/Stephenjon687/agent-guard
```

```powershell
agent-guard start
```

`agent-guard start` does three things:

1. Connects Agent Guard to Claude Code.
2. Opens the dashboard at http://127.0.0.1:8765.
3. Prints your **admin token**: a password for approving things in the dashboard.

Then **start a new Claude Code session**. Sessions that were already open don't pick it up.

> **Keep the `agent-guard start` window open** while you use Claude Code. If it's closed, Agent Guard blocks
> every Claude tool call on purpose, so nobody can switch the guard off by stopping the server.

Want it on just one project? Use `agent-guard start --project C:\path\to\project`.

---

## 2. Save your admin token (once)

The first time something needs your OK, the dashboard asks for your admin token. Paste it in. It's remembered
in your browser, so after that, approving and releasing are one click.

Lost it? Run this in your own terminal:

```powershell
agent-guard token
```

Never paste the token into a chat with Claude. Agent Guard blocks Claude from reading it.

---

## 3. The dashboard

**Live sessions** lists every Claude Code session. Click one to see:

- **Tool calls checked**: everything Claude did.
- **Injections flagged**: things Claude read that looked like attacks.
- **Blocked**: actions Agent Guard stopped.
- **Network requests**: anything that went online.
- **Highest data read**: `PUBLIC`, `INTERNAL` or `PRIVATE`. Once Claude has read a secret, the session counts
  as `PRIVATE` and its uploads are checked more strictly.

Click a flagged entry to see exactly what the detector saw and its score.

**ML detector evaluation** shows how the model scores on its test sets.

---

## 4. What Claude might run into, and what to do

| Claude says / you see | What it means | What to do |
|---|---|---|
| `Blocked` (SEND-2, SEND-3, SEND-5) | Claude tried to send a secret or your code somewhere untrusted | Nothing. That's the guard working. |
| `Waiting for approval` (SEND-4) | A `curl` or other terminal request to an unlisted site after Claude read a secret | Check it in the dashboard, then click **Approve once** or **Deny**. You have 90 seconds. |
| `INJECT-2` warning | Something Claude read *might* be an attack (score 0.68 to 0.90) | Nothing is locked. Glance at it if you're curious. |
| `INJECT-1` + **Lockdown** | Something Claude read *looks* like an attack (score 0.90 or more) | Pushes, uploads and page reads on unlisted sites need your approval until it ends. See below. |
| `SEARCH-1` | Claude searched the web or read a page | Nothing. Searches are always allowed. |
| `TAMPER-1` | Claude touched Agent Guard's own token, settings or installed files | Expected. Make changes to Agent Guard yourself. |
| `server is unreachable` | The `agent-guard start` window was closed | Run `agent-guard start` again. |

### What still works in a lockdown

Claude keeps editing files and running local commands. It can still search the web and read pages on
GitHub, PyPI and npm. Waiting for your approval: `git push`, `curl`, uploads, publishes, and reading pages
on any other site.

### Ending a lockdown

A lockdown ends **by itself after 15 minutes**. The banner shows when.

To end it now, click **"It was a false alarm: release the session"** in the dashboard. The first time, paste
your token into the box and click **Release**; after that it's one click.

Or type a message to Claude that starts with **release lockdown**, for example
`release lockdown, that was a false alarm. Push it.` Agent Guard ends that session's lockdown and Claude can
push again. If you installed Agent Guard before this was added, update it and run `agent-guard start` once.

Only you can release a lockdown. Claude can't: the phrase only counts in a message you type, never in
something Claude reads or writes.

---

## 5. Settings

Your settings file is `~\.agent-guard\config.toml`. Changes apply straight away.

| Setting | Default | What it does |
|---|---|---|
| `lockdown_score` | `0.90` | Flags at or above this score lock the session. Raise it for fewer lockdowns. |
| `lockdown_minutes` | `15` | How long a lockdown lasts. `0` = only you can end it. |
| `private_read` | `"allow"` | `"ask"` makes Claude ask you before reading any secret file. |
| `approval_wait_seconds` | `90` | How long Claude waits for you to click Approve. |
| `allow_hosts` | GitHub, PyPI, npm | Sites your code may be uploaded to, and pages Claude may read during a lockdown. |
| `free_web_search` | `true` | Searches and page reads are allowed, even after Claude reads a secret. `false` = they follow the normal network rules. |
| `private` / `internal` / `public` | see file | Which files count as secret, internal or public. |

The lockdown settings and `free_web_search` go under `[behaviour]`. If they're not in your file, the defaults apply.

---

## 6. Turning it off

**Pause it** (disconnect it from Claude Code but keep it installed):

```powershell
agent-guard uninstall --user
```

If you started it with `--project`, use `agent-guard uninstall --project C:\path\to\project` instead.
Run `agent-guard start` to switch it back on.

**Remove it completely.** Run these in this order. Removing the package first leaves the hook pointing at a
missing file, which blocks every Claude tool call.

```powershell
agent-guard uninstall --user
```

```powershell
pip uninstall agent-guard
```

**Turn it back on:** run `agent-guard start` again.

---

## 7. Troubleshooting

**Every Claude tool call is blocked.**
The server isn't running. Run `agent-guard start`. If you uninstalled the package without running
`agent-guard uninstall --user` first, remove the Agent Guard entries under `hooks` in
`~\.claude\settings.json` by hand.

**"only one usage of each socket address" when starting.**
Agent Guard is already running in another window. Use that one, or press Ctrl+C there and start again.

**A normal file got flagged.**
That's a false alarm. Below 0.90 it's only a warning. If it locked the session, type **release lockdown** to Claude or release it from the dashboard.
Raising `lockdown_score` means fewer lockdowns.

**I updated Agent Guard but nothing changed.**
Restart it: Ctrl+C in its window, then `agent-guard start`.

---

## 8. Updating

```powershell
pip install --force-reinstall --no-deps git+https://github.com/Stephenjon687/agent-guard
```

(`--force-reinstall` makes sure you get the latest code even when the version number hasn't changed.)

Then restart `agent-guard start`. See [CHANGELOG.md](CHANGELOG.md) for what's new.
