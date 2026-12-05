"""The `agent-guard` command.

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
    # PreToolUse checks each call before it runs; PostToolUse sends what it returned to the ML scan.
    for event, t in (("PreToolUse", timeout), ("PostToolUse", 30)):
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


def cmd_install(args: argparse.Namespace) -> int:
    py = Path(sys.executable).as_posix()
    # The hook is run by file path: it only uses the standard library, so it starts fast.
    command = f'"{py}" "{HOOK.as_posix()}" --url {args.url} --on-server-down {args.on_server_down}'
    path = _settings_path(args)
    write_hook(path, command, timeout=args.wait + 30)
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
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
