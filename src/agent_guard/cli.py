"""The `agent-guard` command.

  agent-guard start                         one step: connect Claude Code, open the dashboard, start guarding
  agent-guard serve                         start the server and dashboard (http://127.0.0.1:8765)
  agent-guard install --project PATH        add the hook for Claude Code sessions in one folder
  agent-guard install --user                add the hook for every Claude Code session
  agent-guard uninstall --project PATH      remove it again (or --user)
  agent-guard token                         print the admin token you paste into the dashboard
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

HOOK = Path(__file__).resolve().parent / "hook.py"
MARKER = "agent_guard/hook.py"
DEFAULT_PORT = 8765


def _settings_path(args: argparse.Namespace) -> Path:
    if args.user:
        return Path.home() / ".claude" / "settings.json"
    return Path(args.project).expanduser().resolve() / ".claude" / "settings.json"


def write_hook(path: Path, command: str | None, timeout: int = 120) -> None:
    """Add (command) or remove (None) the Agent Guard hook, keeping every other setting."""
    settings = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    if path.exists():
        shutil.copy2(path, path.with_name(path.name + ".bak-agent-guard"))
    hooks = settings.setdefault("hooks", {})
    # PreToolUse checks each call before it runs; PostToolUse sends what it returned to the ML scan;
    # UserPromptSubmit lets the user end a lockdown by typing "release lockdown".
    for event, t in (("PreToolUse", timeout), ("PostToolUse", 30), ("UserPromptSubmit", 30)):
        entries = hooks.setdefault(event, [])
        for entry in entries:  # drop any earlier Agent Guard entry so installing twice doesn't add it twice
            entry["hooks"] = [h for h in entry.get("hooks", []) if MARKER not in h.get("command", "")]
        entries[:] = [e for e in entries if e.get("hooks")]
        if command:
            entries.append({"matcher": "*", "hooks": [{"type": "command", "command": command, "timeout": t}]})
        if not entries:
            hooks.pop(event)
    if not settings["hooks"]:
        settings.pop("hooks")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(settings, indent=2) + "\n", encoding="utf-8")


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from . import service
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print(f"Warning: binding to {args.host} lets other machines reach the approval API.", file=sys.stderr)
    service.init()
    print(f"Agent Guard dashboard: http://{args.host}:{args.port}")
    print(f"Config: {service.config_path()}   Admin token: run `agent-guard token`")
    uvicorn.run("agent_guard.app:app", host=args.host, port=args.port, log_level="warning")
    return 0


def _install(path: Path, url: str, on_server_down: str = "block", wait: int = 90) -> None:
    py = Path(sys.executable).as_posix()
    # The hook is run by file path: it only uses the standard library, so it starts fast.
    command = f'"{py}" "{HOOK.as_posix()}" --url {url} --on-server-down {on_server_down}'
    write_hook(path, command, timeout=wait + 30)


def is_installed(path: Path) -> bool:
    """Installed and current: hooks written before "release lockdown" existed lack UserPromptSubmit."""
    if not path.exists() or MARKER not in (text := path.read_text(encoding="utf-8")):
        return False
    prompt = json.loads(text).get("hooks", {}).get("UserPromptSubmit", [])
    return any(MARKER in h.get("command", "") for e in prompt for h in e.get("hooks", []))


def cmd_start(args: argparse.Namespace) -> int:
    """Everything a new user needs, in one command."""
    import webbrowser

    from . import service
    path = _settings_path(args)
    url = f"http://127.0.0.1:{args.port}"
    if not is_installed(path):
        # Keep an earlier --on-server-down choice when upgrading an older install.
        keep = "allow" if path.exists() and "--on-server-down allow" in path.read_text(encoding="utf-8") else "block"
        _install(path, url, keep)
    service.init()
    where = "every Claude Code session" if args.user else f"Claude Code sessions in {args.project}"
    print(f"""
  Agent Guard is on.

  Protecting:  {where}  (start a new Claude Code session to pick it up)
  Dashboard:   {url}
  Admin token: {service.admin_token()}
               (paste it into the dashboard to approve or deny requests; never give it to the AI)

  Keep this window open while you use Claude Code: while it's closed, Claude Code's tool calls are blocked.
  To remove Agent Guard: agent-guard uninstall {"--user" if args.user else f'--project "{args.project}"'}
""", flush=True)
    if not args.no_browser:
        webbrowser.open(url)
    import uvicorn
    uvicorn.run("agent_guard.app:app", host="127.0.0.1", port=args.port, log_level="warning")
    return 0


def cmd_install(args: argparse.Namespace) -> int:
    path = _settings_path(args)
    _install(path, args.url, args.on_server_down, args.wait)
    print(f"Installed the Agent Guard hook in {path}")
    print("Start a new Claude Code session there for it to take effect, and keep `agent-guard serve` running.")
    return 0


def cmd_uninstall(args: argparse.Namespace) -> int:
    path = _settings_path(args)
    if not path.exists():
        print(f"Nothing to remove: {path} does not exist.")
        return 0
    write_hook(path, None)
    print(f"Removed the Agent Guard hook from {path}")
    return 0


def cmd_token(_: argparse.Namespace) -> int:
    from . import service
    print(service.admin_token())
    print(f"(stored in {service.token_path()})", file=sys.stderr)
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="agent-guard", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    st = sub.add_parser("start", help="connect Claude Code, open the dashboard and start guarding (one step)")
    st.add_argument("--project", help="only protect Claude Code sessions in this folder (default: all sessions)")
    st.add_argument("--port", type=int, default=DEFAULT_PORT)
    st.add_argument("--no-browser", action="store_true", help="don't open the dashboard")
    st.set_defaults(func=cmd_start, user=False)

    s = sub.add_parser("serve", help="start the server and dashboard")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=DEFAULT_PORT)
    s.set_defaults(func=cmd_serve)

    for name, func in (("install", cmd_install), ("uninstall", cmd_uninstall)):
        p = sub.add_parser(name, help=f"{name} the Claude Code hook")
        where = p.add_mutually_exclusive_group(required=True)
        where.add_argument("--project", help="only Claude Code sessions in this folder")
        where.add_argument("--user", action="store_true", help="every Claude Code session")
        if name == "install":
            p.add_argument("--url", default=f"http://127.0.0.1:{DEFAULT_PORT}")
            p.add_argument("--on-server-down", choices=["block", "allow"], default="block")
            p.add_argument("--wait", type=int, default=90, help="seconds the hook waits for an approval")
        p.set_defaults(func=func)

    t = sub.add_parser("token", help="print the admin token for approving in the dashboard")
    t.set_defaults(func=cmd_token)

    args = ap.parse_args(argv)
    if args.cmd == "start":
        args.user = not args.project
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
