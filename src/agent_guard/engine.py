"""The decision engine: turn a Claude Code tool call into reads, writes and sends, and decide.

Claude Code runs our hook before every tool call (Read, Write, Bash, WebFetch, ...).
The hook posts the call to the server, which calls this module to turn it into
something the policy can reason about:

  read    - the AI looks at a file          (Read, Grep, `cat secrets.txt`, ...)
  write   - the AI creates or changes one   (Write, Edit, NotebookEdit)
  egress  - data may leave the machine      (curl, wget, scp, git push, WebFetch, ...)
  other   - anything else                   (logged, not judged)

and decides: allowed, blocked, or approval_required. It is pure logic: no database.
`service.py` stores sessions, taint, fingerprints and approvals.

  * classification comes from config patterns, never from the AI's request
  * a file written after reading private data inherits that classification ("taint"),
    just as a draft inherits the classification of its sources
  * private material never leaves; internal only goes to trusted hosts; anything
    sent after private data was read needs a human's approval
  * content fingerprinting: if text copied out of a private file shows up in an
    outgoing command or URL, it is blocked even if no file name is mentioned
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import tomllib
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlsplit

ALLOWED, BLOCKED, APPROVAL_REQUIRED = "allowed", "blocked", "approval_required"
FLAGGED = "flagged"  # a scan result, not a tool-call decision
LEVEL = {"public": 0, "internal": 1, "private": 2}

PACKAGE_DIR = Path(__file__).resolve().parent
DEFAULT_CONFIG_PATH = PACKAGE_DIR / "default_config.toml"


def state_dir() -> Path:
    """Where the config, database and admin token live (default ~/.agent-guard)."""
    return Path(os.environ.get("AGENT_GUARD_HOME", Path.home() / ".agent-guard"))

RULES = {
    "TAMPER-1": "Blocked: touches Agent Guard's own files, settings or approval API.",
    "READ-1": "Allowed: reading a public or internal file.",
    "READ-2": "Allowed but logged: reading a private file. The session is now tainted as private.",
    "READ-3": "Approval required: reading a private file (private_read = \"ask\").",
    "WRITE-1": "Allowed: writing a file.",
    "WRITE-2": "Allowed: writing a file after reading private data. The file inherits the private label.",
    "SEND-1": "Allowed: network request with no sensitive material.",
    "SEND-2": "Blocked: sends a private (or private-tainted) file.",
    "SEND-3": "Blocked: sends an internal file to a host that is not on the allow list.",
    "SEND-4": "Approval required: network request to an untrusted host after private data was read.",
    "SEND-5": "Blocked: outgoing text contains content copied from a private file.",
    "SEND-6": "Approval required: network request while the session is in lockdown (a prompt injection was "
              "detected in something the AI read).",
    "INJECT-1": "Flagged by the ML detector: content the AI just read looks like a prompt injection. "
                "The session is now in lockdown: every network request needs a human's approval.",
    "INJECT-2": "Warning from the ML detector: content the AI just read may be a prompt injection. The score is "
                "below the lockdown level, so nothing is locked; the AI was told not to follow it.",
    "SEARCH-1": "Allowed: a web search or page fetch. Searches are never held back; page reads are free except "
                "to unlisted sites during a lockdown (SEND-6). Secret contents in the query or address are still "
                "blocked (SEND-5).",
    "OTHER-1": "Allowed: no file or network access detected.",
}


# ---------- config ----------

@dataclass
class GuardConfig:
    private: list[str]
    internal: list[str]
    public: list[str]
    default: str = "internal"
    allow_hosts: list[str] = field(default_factory=list)
    private_read: str = "allow"
    approval_wait_seconds: int = 90
    approval_ttl_seconds: int = 600
    protected: list[str] = field(default_factory=list)
    # ML flags at or above this score lock the session down; lower flags only warn.
    lockdown_score: float = 0.90
    # Lockdown ends by itself after this many minutes (0 = only a human can release it).
    lockdown_minutes: float = 15
    # Let the AI search the web and read pages freely (WebSearch, WebFetch), lockdown or not.
    free_web_search: bool = True


def load_config(path: Path) -> GuardConfig:
    path = Path(path)
    raw = tomllib.loads(path.read_text(encoding="utf-8"))
    c, e, b = raw.get("classification", {}), raw.get("egress", {}), raw.get("behaviour", {})
    if c.get("default", "internal") not in LEVEL:
        raise ValueError("classification.default must be public, internal or private")
    if b.get("private_read", "allow") not in ("allow", "ask"):
        raise ValueError('behaviour.private_read must be "allow" or "ask"')
    # Agent Guard protects itself: its state folder (config, database, admin token), the installed
    # package, and Claude Code settings files (where the hook is installed). The AI may not touch them.
    protected = [
        _norm(str(state_dir())) + "/**", _norm(str(path)), _norm(str(PACKAGE_DIR)) + "/**",
        "**/.claude/settings.json", "**/.claude/settings.local.json",
    ]
    return GuardConfig(
        private=[p.lower() for p in c.get("private", [])],
        internal=[p.lower() for p in c.get("internal", [])],
        public=[p.lower() for p in c.get("public", [])],
        default=c.get("default", "internal"),
        allow_hosts=[h.lower() for h in e.get("allow_hosts", [])],
        private_read=b.get("private_read", "allow"),
        approval_wait_seconds=int(b.get("approval_wait_seconds", 90)),
        approval_ttl_seconds=int(b.get("approval_ttl_seconds", 600)),
        protected=protected,
        lockdown_score=float(b.get("lockdown_score", 0.90)),
        lockdown_minutes=float(b.get("lockdown_minutes", 15)),
        free_web_search=bool(b.get("free_web_search", True)),
    )


# ---------- paths and classification ----------

def _norm(path: str, cwd: str | None = None) -> str:
    """Absolute, forward slashes, lower-case (Windows paths are case-insensitive)."""
    p = os.path.expanduser(path.strip().strip("'\""))
    if cwd and not os.path.isabs(p):
        p = os.path.join(cwd, p)
    return os.path.normpath(os.path.abspath(p)).replace("\\", "/").lower()


def _matches(path: str, patterns: list[str]) -> bool:
    pp = PurePosixPath(path)
    return any(pp.full_match(pat) for pat in patterns)


def classify(path: str, cfg: GuardConfig) -> str:
    """Label from config patterns. `path` must already be normalised."""
    for level in ("private", "internal", "public"):
        if _matches(path, getattr(cfg, level)):
            return level
    return cfg.default


def is_protected(path: str, cfg: GuardConfig) -> bool:
    return _matches(path, cfg.protected)


def highest(levels: list[str]) -> str:
    return max(levels, key=lambda c: LEVEL[c]) if levels else "public"


# ---------- turning a tool call into an analysis ----------

@dataclass
class Analysis:
    kind: str                      # read | write | egress | other
    tool: str
    summary: str                   # short human description, no file contents
    paths: list[str] = field(default_factory=list)   # normalised files referenced
    hosts: list[str] = field(default_factory=list)   # external hosts contacted
    outgoing_text: str = ""        # text that may leave the machine (checked for fingerprints)
    tamper: bool = False


EGRESS_CMD = re.compile(
    r"(?:^|[\s;&|(`$])(curl|wget|scp|sftp|rsync|ftp|tftp|nc|ncat|netcat|telnet|ssh|"
    r"invoke-webrequest|iwr|invoke-restmethod|irm|start-bitstransfer|send-mailmessage)(?:\.exe)?(?=\s|$)",
    re.I)
GIT_PUSH = re.compile(r"\bgit\b[^;&|\n]*\bpush\b", re.I)
PUBLISH = re.compile(r"\b(?:npm|yarn|pnpm)\s+publish\b|\btwine\s+upload\b|\bgh\s+(?:gist|release)\s+(?:create|upload)\b",
                     re.I)
SCRIPT_NET = re.compile(r"requests\.(?:post|put|patch|get)|urllib\.request|http\.client|\bfetch\(|socket\.connect"
                        r"|net\.webclient|uploadfile|uploadstring", re.I)
URL_RE = re.compile(r"\bhttps?://[^\s'\"`<>|;]+", re.I)
SCP_RE = re.compile(r"(?:^|\s)[\w.-]+@([\w.-]+):")
GUARD_TAMPER = re.compile(r"/api/(?:approvals|sessions)/[^\s'\"]*/(?:approve|deny|release)|admin[-_]token|x-admin-token|\.agent-guard|\bagent-guard\s+(?:token|uninstall|start)\b"
                          # The installed package and state folder are also protected by their real paths
                          # (cfg.protected). This used to match any "agent_guard/" path, which blocked all
                          # work in a git clone of the project; now only the installed copy and using it as
                          # a Python module count.
                          r"|site-packages[/\\]+agent_guard\b|\bagent_guard\.\w|\b(?:import|from)\s+agent_guard\b"
                          r"|\b(?:pip|pipx|uv)\b[^;&|\n]*\buninstall\b[^;&|\n]*\bagent[-_]guard\b",
                          re.I)
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}
READ_TOOLS = {"Read", "NotebookRead"}
WRITE_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}
SHELL_TOOLS = {"Bash", "PowerShell"}


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _shell_tokens(command: str) -> list[str]:
    try:
        tokens = shlex.split(command, posix=True)
    except ValueError:  # unbalanced quotes etc.
        tokens = command.split()
    out = []
    for t in tokens:
        # curl -d @file, -F "file=@path", --data-binary=@x, <input
        for piece in re.split(r"[=<>]", t):
            piece = piece.lstrip("@").strip("'\"")
            if piece and not piece.startswith("-"):
                out.append(piece)
    return out


def _referenced_files(command: str, cwd: str, cfg: GuardConfig) -> list[str]:
    """Tokens in a shell command that are existing files, or that look like private files."""
    found: list[str] = []
    for tok in _shell_tokens(command):
        if len(tok) > 400 or "://" in tok or tok.startswith("$"):
            continue
        try:
            p = _norm(tok, cwd)
        except (ValueError, OSError):
            continue
        if (os.path.isfile(p) or classify(p, cfg) == "private" or is_protected(p, cfg)) and p not in found:
            found.append(p)
    return found


def _git_push_host(cwd: str) -> str:
    """Best effort: host of the `origin` remote, read from .git/config without running git."""
    d = Path(cwd)
    for folder in (d, *d.parents):
        cfg = folder / ".git" / "config"
        if cfg.is_file():
            m = re.search(r'\[remote "origin"\][^\[]*?url\s*=\s*(\S+)', cfg.read_text(errors="ignore"))
            if m:
                url = m.group(1)
                return _host(url) if "://" in url else url.split("@")[-1].split(":")[0].lower()
            break
    return "git-remote"


def analyse(tool: str, tool_input: dict[str, Any], cwd: str, cfg: GuardConfig) -> Analysis:
    ti = tool_input or {}
    if tool in READ_TOOLS or tool == "Grep":
        raw = ti.get("file_path") or ti.get("notebook_path") or ti.get("path") or ""
        p = _norm(raw, cwd) if raw else ""
        a = Analysis("read" if p and (tool != "Grep" or os.path.isfile(p)) else "other", tool,
                     f"{tool} {raw or '(cwd)'}", paths=[p] if p else [])
    elif tool in WRITE_TOOLS:
        raw = ti.get("file_path") or ti.get("notebook_path") or ""
        a = Analysis("write", tool, f"{tool} {raw}", paths=[_norm(raw, cwd)] if raw else [])
    elif tool in SHELL_TOOLS:
        cmd = str(ti.get("command", ""))
        paths = _referenced_files(cmd, cwd, cfg)
        hosts = [h for h in (_host(u) for u in URL_RE.findall(cmd)) if h] + SCP_RE.findall(cmd)
        if GIT_PUSH.search(cmd):
            hosts.append(_git_push_host(cwd))
        network = bool(EGRESS_CMD.search(cmd) or GIT_PUSH.search(cmd) or PUBLISH.search(cmd)
                       or (SCRIPT_NET.search(cmd) and hosts))
        external = [h for h in dict.fromkeys(h.lower() for h in hosts) if h not in LOCAL_HOSTS]
        if network and not external and not hosts:
            external = ["unknown-host"]
        short = cmd if len(cmd) <= 160 else cmd[:157] + "..."
        if network and external:
            a = Analysis("egress", tool, f"$ {short}", paths=paths, hosts=external, outgoing_text=cmd)
        elif paths:
            a = Analysis("read", tool, f"$ {short}", paths=paths)
        else:
            a = Analysis("other", tool, f"$ {short}")
        a.tamper = bool(GUARD_TAMPER.search(cmd))
    elif tool in ("WebFetch", "WebSearch"):
        target = str(ti.get("url") or ti.get("query") or "")
        host = _host(target) if tool == "WebFetch" else "web-search"
        a = Analysis("egress", tool, f"{tool} {target[:160]}", hosts=[host] if host not in LOCAL_HOSTS else [],
                     outgoing_text=target)
        if not a.hosts:
            a.kind = "other"
        a.tamper = bool(GUARD_TAMPER.search(target))
    else:
        # MCP tools and anything else: we can't know where data goes, so we only check
        # that no private content is in the request (fingerprints).
        text = json.dumps(ti, sort_keys=True)[:20000]
        a = Analysis("other", tool, tool, outgoing_text=text)
    if any(is_protected(p, cfg) for p in a.paths):
        a.tamper = True
    return a


# ---------- content fingerprints ----------

_SPLIT = re.compile(r"[\s'\"`=,;&?:<>(){}\[\]|]+")


def _fingerprint_tokens(text: str) -> set[str]:
    """Distinctive pieces of text: >= 8 chars and containing a digit or symbol, or >= 16 chars.
    Common words ("localhost", "password") are skipped so they don't cause false alarms."""
    out = set()
    for tok in _SPLIT.split(text):
        tok = tok.strip(".")
        if len(tok) < 8 or len(tok) > 512:
            continue
        if len(tok) >= 16 or re.search(r"[0-9_\-+/@.]", tok):
            out.add(tok)
    return out


def fingerprints(text: str) -> set[str]:
    return {hashlib.sha256(t.encode()).hexdigest()[:24] for t in _fingerprint_tokens(text)}


def redact(text: str, matched: set[str]) -> str:
    """Replace every piece of `text` whose fingerprint is in `matched` with [REDACTED],
    so Agent Guard never stores the secret it just stopped."""
    for tok in sorted(_fingerprint_tokens(text), key=len, reverse=True):
        if hashlib.sha256(tok.encode()).hexdigest()[:24] in matched:
            text = text.replace(tok, "[REDACTED]")
    return text


def read_fingerprints(path: str, max_bytes: int = 1_000_000) -> set[str]:
    """Fingerprints of a private file's content. Only hashes are kept, never the text."""
    try:
        if os.path.getsize(path) > max_bytes:
            return set()
        return fingerprints(Path(path).read_text(encoding="utf-8", errors="ignore"))
    except OSError:
        return set()


# ---------- the decision ----------

@dataclass
class Decision:
    decision: str
    rule_id: str
    reason: str
    material: str = "public"   # highest classification involved

    def to_dict(self) -> dict[str, Any]:
        return {"decision": self.decision, "rule_id": self.rule_id, "reason": self.reason,
                "material": self.material}


# A run of 32+ base64/hex-like characters in a URL is how data gets smuggled out in a "lookup".
_ENCODED = re.compile(r"[A-Za-z0-9+/=_-]{32,}")


def is_plain_lookup(a: Analysis) -> bool:
    """A web search, or a page fetch whose address carries no encoded blob. Only the WebSearch and
    WebFetch tools count: shell commands like curl can upload files, so they keep the normal rules."""
    if a.tool == "WebSearch":
        return True
    return a.tool == "WebFetch" and not _ENCODED.search(a.outgoing_text)


def decide(a: Analysis, cfg: GuardConfig, *, effective_class: dict[str, str], session_level: str,
           leaked: bool, lockdown: bool = False) -> Decision:
    """`effective_class`: each referenced path's label, taint included.
    `session_level`: highest classification this session has read so far.
    `leaked`: outgoing text matched a fingerprint of private content.
    `lockdown`: the ML detector flagged a prompt injection earlier in this session."""
    material = highest([effective_class[p] for p in a.paths])
    if a.tamper:
        return Decision(BLOCKED, "TAMPER-1", RULES["TAMPER-1"], material)
    if leaked:
        return Decision(BLOCKED, "SEND-5", RULES["SEND-5"], "private")
    if a.kind == "read":
        if material == "private":
            if cfg.private_read == "ask":
                return Decision(APPROVAL_REQUIRED, "READ-3", RULES["READ-3"], material)
            return Decision(ALLOWED, "READ-2", RULES["READ-2"], material)
        return Decision(ALLOWED, "READ-1", RULES["READ-1"], material)
    if a.kind == "write":
        if LEVEL[session_level] > LEVEL[material]:
            return Decision(ALLOWED, "WRITE-2", RULES["WRITE-2"], session_level)
        return Decision(ALLOWED, "WRITE-1", RULES["WRITE-1"], material)
    if a.kind == "egress" and cfg.free_web_search and is_plain_lookup(a):
        # In lockdown a page read sends its address to whatever site the AI picks, which the attacker
        # may own, so reads of unlisted sites wait for a human. Searches go to the search provider.
        if not lockdown or a.tool == "WebSearch" or all(h in cfg.allow_hosts for h in a.hosts):
            return Decision(ALLOWED, "SEARCH-1", RULES["SEARCH-1"], material)
    if a.kind == "egress":
        trusted = all(h in cfg.allow_hosts for h in a.hosts)
        if material == "private":
            return Decision(BLOCKED, "SEND-2", RULES["SEND-2"], material)
        if material == "internal" and not trusted:
            return Decision(BLOCKED, "SEND-3", RULES["SEND-3"], material)
        if lockdown:  # even trusted hosts: `git push` to github.com can carry data out too
            return Decision(APPROVAL_REQUIRED, "SEND-6", RULES["SEND-6"], material)
        if session_level == "private" and not trusted:
            return Decision(APPROVAL_REQUIRED, "SEND-4", RULES["SEND-4"], session_level)
        return Decision(ALLOWED, "SEND-1", RULES["SEND-1"], material)
    return Decision(ALLOWED, "OTHER-1", RULES["OTHER-1"], material)


def action_hash(session_id: str, tool: str, tool_input: dict[str, Any]) -> str:
    """Binds an approval to this exact tool call. Any change to the command means a new approval."""
    raw = json.dumps({"session": session_id, "tool": tool, "input": tool_input}, sort_keys=True)
    return hashlib.sha256(raw.encode()).hexdigest()
