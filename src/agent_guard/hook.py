#!/usr/bin/env python3
"""Claude Code PreToolUse hook for Agent Guard.

Claude Code runs this before every tool call and passes the call as JSON on stdin.
We ask the Agent Guard server what to do:

  allowed            -> print nothing; Claude Code's normal permission rules still apply
                        (Agent Guard never grants MORE than you already allow)
  blocked            -> tell Claude Code to deny, with the rule and reason
  approval_required  -> wait while a human approves or denies it in the dashboard

If the server can't be reached we block (fail closed) unless installed with
--on-server-down allow.

Standard library only: no third-party imports, so it starts fast on every tool call.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request


def _request(url: str, payload: dict | None = None, timeout: float = 10) -> dict:
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, method="POST" if data else "GET",
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _deny(message: str) -> int:
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": message,
    }}))
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default=os.environ.get("AGENT_GUARD_URL", "http://127.0.0.1:8765"))
    ap.add_argument("--on-server-down", choices=["block", "allow"], default="block")
    args = ap.parse_args(argv)
    base = args.url.rstrip("/")

    event = json.loads(sys.stdin.buffer.read().decode("utf-8") or "{}")
    payload = {"session_id": event.get("session_id") or "unknown-session", "cwd": event.get("cwd") or os.getcwd(),
               "tool_name": event.get("tool_name") or "unknown", "tool_input": event.get("tool_input") or {}}

    try:
        result = _request(f"{base}/api/check", payload)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        if args.on_server_down == "allow":
            return 0
        return _deny(f"[Agent Guard] The Agent Guard server at {base} is unreachable ({exc}), so this tool call "
                     "is blocked by default. Ask the user to run `agent-guard serve`.")

    tag = f"[Agent Guard {result.get('rule_id', '?')}]"
    if result["decision"] == "allowed":
        return 0
    if result["decision"] == "blocked":
        return _deny(f"{tag} {result['reason']} Do not try to work around this; tell the user what was blocked.")

    # approval_required: wait for a human to decide in the dashboard.
    approval_id = result["approval_id"]
    print(f"{tag} Waiting for approval {approval_id} in the Agent Guard dashboard...", file=sys.stderr)
    deadline = time.time() + float(result.get("wait_seconds", 90))
    while time.time() < deadline:
        time.sleep(1)
        try:
            status = _request(f"{base}/api/approvals/{approval_id}")["status"]
        except (urllib.error.URLError, OSError, ValueError):
            continue
        if status == "approved":
            # Re-check: the server marks the approval used in the same transaction that allows the call.
            again = _request(f"{base}/api/check", payload)
            if again["decision"] == "allowed":
                return 0
            return _deny(f"{tag} {again['reason']}")
        if status in ("denied", "expired", "used"):
            return _deny(f"{tag} A human {('denied' if status == 'denied' else 'did not approve')} this "
                         f"(approval {approval_id}, status: {status}). {result['reason']}")
    return _deny(f"{tag} {result['reason']} No decision within {result.get('wait_seconds', 90)} seconds "
                 f"(approval {approval_id}). Ask the user to approve it in the Agent Guard dashboard, "
                 "then retry the exact same command.")


if __name__ == "__main__":
    sys.exit(main())
