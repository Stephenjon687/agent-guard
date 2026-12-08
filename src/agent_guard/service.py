"""Storage and decisions: sessions, events, taint, fingerprints and approvals in SQLite.

`check()` is called (through POST /api/check) before every tool call, and `scan()` (through
POST /api/scan) after one, with what the tool returned. Everything it
decides and records happens in ONE SQLite transaction, so two tool calls can't both use
the same approval, and taint is never half-written.

Privacy: we store file paths, hosts, rule ids and a shortened command line. We never
store file contents; private content is kept only as SHA-256 fingerprints, and any
matched secret in a command is replaced with [REDACTED] before it is saved.
"""

from __future__ import annotations

import hmac
import json
import secrets
import shutil
import sqlite3
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from . import engine
from .engine import ALLOWED, APPROVAL_REQUIRED, BLOCKED, FLAGGED, LEVEL


def now() -> float:
    """Wrapped so tests can move the clock forward to test expiry."""
    return time.time()


class GuardError(Exception):
    """An approval can't be found, decided or used. `code` maps to an HTTP status."""

    def __init__(self, message: str, code: int = 409):
        super().__init__(message)
        self.code = code


SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY, cwd TEXT, first_ts REAL NOT NULL, last_ts REAL NOT NULL,
    level TEXT NOT NULL DEFAULT 'public', lockdown_ts REAL, lockdown_score REAL);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL, ts REAL NOT NULL,
    tool TEXT NOT NULL, kind TEXT NOT NULL, summary TEXT NOT NULL,
    paths_json TEXT NOT NULL, hosts_json TEXT NOT NULL, material TEXT NOT NULL,
    decision TEXT NOT NULL, rule_id TEXT NOT NULL, reason TEXT NOT NULL, approval_id TEXT,
    score REAL, evidence TEXT);
CREATE TABLE IF NOT EXISTS taint (
    path TEXT PRIMARY KEY, classification TEXT NOT NULL, session_id TEXT, ts REAL NOT NULL);
CREATE TABLE IF NOT EXISTS fingerprints (
    fp TEXT PRIMARY KEY, source_path TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS approvals (
    approval_id TEXT PRIMARY KEY, session_id TEXT NOT NULL, action_hash TEXT NOT NULL,
    tool TEXT NOT NULL, summary TEXT NOT NULL, rule_id TEXT NOT NULL,
    status TEXT NOT NULL,  -- pending | approved | denied | used | expired
    created_at REAL NOT NULL, decided_at REAL, decided_by TEXT, expires_at REAL NOT NULL, used_at REAL);
CREATE INDEX IF NOT EXISTS events_session ON events(session_id, id);
"""


# ---------- files: config, database, admin token ----------

def config_path() -> Path:
    return engine.state_dir() / "config.toml"


def db_path() -> Path:
    return engine.state_dir() / "guard.db"


def token_path() -> Path:
    return engine.state_dir() / "admin-token"


_config: tuple[float, Path, engine.GuardConfig] | None = None


def config() -> engine.GuardConfig:
    """Load ~/.agent-guard/config.toml (copied from the defaults on first use).
    Reloaded whenever the file changes, so edits apply without a restart."""
    global _config
    path = config_path()
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(engine.DEFAULT_CONFIG_PATH, path)
    mtime = path.stat().st_mtime
    if _config is None or _config[0] != mtime or _config[1] != path:
        _config = (mtime, path, engine.load_config(path))
    return _config[2]


@contextmanager
def connect() -> Iterator[sqlite3.Connection]:
    db_path().parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path(), isolation_level=None, timeout=10)  # we manage transactions ourselves
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()  # an unfinished transaction is rolled back here


def init() -> None:
    config()
    with connect() as conn:
        conn.executescript(SCHEMA)
        # Databases created before the ML detector existed lack these columns.
        for table, col in (("sessions", "lockdown_ts REAL"), ("sessions", "lockdown_score REAL"),
                           ("events", "score REAL"), ("events", "evidence TEXT")):
            have = {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}
            if col.split()[0] not in have:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {col}")
    admin_token()  # create it now so the user can find it before the first approval


def admin_token() -> str:
    """Only a human holding this token may approve. The AI is blocked from reading the file."""
    p = token_path()
    if not p.exists():
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(secrets.token_urlsafe(24), encoding="utf-8")
        try:
            p.chmod(0o600)
        except OSError:
            pass
    return p.read_text(encoding="utf-8").strip()


def check_token(token: str | None) -> None:
    if not token or not hmac.compare_digest(token, admin_token()):
        raise GuardError("A valid admin token is required to approve or deny.", 401)


# ---------- the hook's entry point ----------

def _effective_classes(conn: sqlite3.Connection, paths: list[str], cfg: engine.GuardConfig) -> dict[str, str]:
    out = {}
    for p in paths:
        base = engine.classify(p, cfg)
        row = conn.execute("SELECT classification FROM taint WHERE path = ?", (p,)).fetchone()
        out[p] = engine.highest([base, row["classification"]]) if row else base
    return out


def _matched_fingerprints(conn: sqlite3.Connection, text: str) -> set[str]:
    """Fingerprints in `text` that belong to content read from a private file."""
    fps = list(engine.fingerprints(text)) if text else []
    found: set[str] = set()
    for i in range(0, len(fps), 500):
        chunk = fps[i:i + 500]
        q = f"SELECT fp FROM fingerprints WHERE fp IN ({','.join('?' * len(chunk))})"
        found.update(r[0] for r in conn.execute(q, chunk))
    return found


def check(session_id: str, cwd: str, tool: str, tool_input: dict[str, Any]) -> dict[str, Any]:
    cfg = config()
    a = engine.analyse(tool, tool_input, cwd or ".", cfg)
    ts = now()
    ahash = engine.action_hash(session_id, tool, tool_input)
    approval_id = None
    with connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        _expire_lockdowns(conn, cfg, ts)
        sess = conn.execute("SELECT level, lockdown_ts FROM sessions WHERE session_id = ?", (session_id,)).fetchone()
        level = sess["level"] if sess else "public"
        lockdown = bool(sess and sess["lockdown_ts"])
        eff = _effective_classes(conn, a.paths, cfg)
        matched = _matched_fingerprints(conn, a.outgoing_text)
        if matched:
            a.summary = engine.redact(a.summary, matched)
        d = engine.decide(a, cfg, effective_class=eff, session_level=level, leaked=bool(matched),
                          lockdown=lockdown)

        if d.decision == APPROVAL_REQUIRED:
            conn.execute("UPDATE approvals SET status = 'expired' WHERE status IN ('pending','approved')"
                         " AND expires_at < ?", (ts,))
            row = conn.execute(
                "SELECT approval_id, status, decided_by FROM approvals WHERE session_id = ? AND action_hash = ?"
                " AND status IN ('approved','pending') ORDER BY status = 'approved' DESC, created_at DESC LIMIT 1",
                (session_id, ahash)).fetchone()
            if row and row["status"] == "approved":
                # Single use: mark used in the same transaction that allows the call.
                conn.execute("UPDATE approvals SET status = 'used', used_at = ? WHERE approval_id = ?",
                             (ts, row["approval_id"]))
                approval_id = row["approval_id"]
                d = engine.Decision(ALLOWED, d.rule_id, f"Approved by {row['decided_by']} (approval "
                                    f"{approval_id}, now used up).", d.material)
            elif row:
                approval_id = row["approval_id"]
            else:
                approval_id = f"ap-{uuid.uuid4().hex[:8]}"
                conn.execute(
                    "INSERT INTO approvals (approval_id, session_id, action_hash, tool, summary, rule_id, status,"
                    " created_at, expires_at) VALUES (?,?,?,?,?,?, 'pending', ?, ?)",
                    (approval_id, session_id, ahash, tool, a.summary, d.rule_id, ts, ts + cfg.approval_ttl_seconds))

        if d.decision == ALLOWED:
            if a.kind == "read":
                for p, c in eff.items():
                    if c == "private":
                        conn.executemany("INSERT OR IGNORE INTO fingerprints (fp, source_path) VALUES (?, ?)",
                                         [(fp, p) for fp in engine.read_fingerprints(p)])
                level = engine.highest([level, d.material])
            elif a.kind == "write" and LEVEL[level] > LEVEL[engine.highest(list(eff.values()) or ["public"])]:
                for p in a.paths:
                    conn.execute("INSERT INTO taint (path, classification, session_id, ts) VALUES (?,?,?,?)"
                                 " ON CONFLICT(path) DO UPDATE SET classification = excluded.classification,"
                                 " session_id = excluded.session_id, ts = excluded.ts", (p, level, session_id, ts))

        conn.execute("INSERT INTO sessions (session_id, cwd, first_ts, last_ts, level) VALUES (?,?,?,?,?)"
                     " ON CONFLICT(session_id) DO UPDATE SET last_ts = excluded.last_ts, level = excluded.level",
                     (session_id, cwd, ts, ts, level))
        conn.execute(
            "INSERT INTO events (session_id, ts, tool, kind, summary, paths_json, hosts_json, material, decision,"
            " rule_id, reason, approval_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (session_id, ts, tool, a.kind, a.summary, json.dumps(a.paths), json.dumps(a.hosts), d.material,
             d.decision, d.rule_id, d.reason, approval_id))
        conn.execute("COMMIT")
    return {**d.to_dict(), "approval_id": approval_id, "kind": a.kind, "summary": a.summary,
            "wait_seconds": cfg.approval_wait_seconds}


# ---------- the ML prompt-injection scan (after a tool call) ----------

# Tools whose output is the AI's own writing, so there is nothing untrusted to scan.
NO_SCAN_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit", "TodoWrite", "ExitPlanMode"}
# Claude desktop app tools that only return the app's own UI state (task list, branch choice, panes).
# Not the app's session/transcript tools: those can return text other sessions read.
NO_SCAN_PREFIXES = ("mcp__ccd_turn__", "mcp__ccd_directory__", "mcp__ccd_view__", "mcp__ccd_sidebar__",
                    "mcp__ccd_window__")


def no_scan(tool: str) -> bool:
    return tool in NO_SCAN_TOOLS or tool.startswith(NO_SCAN_PREFIXES)


def _expire_lockdowns(conn: sqlite3.Connection, cfg: engine.GuardConfig, ts: float) -> None:
    """Lockdown ends by itself after cfg.lockdown_minutes (0 = only a human can release it)."""
    if cfg.lockdown_minutes > 0:
        conn.execute("UPDATE sessions SET lockdown_ts = NULL WHERE lockdown_ts IS NOT NULL AND lockdown_ts < ?",
                     (ts - cfg.lockdown_minutes * 60,))


def scan(session_id: str, cwd: str, tool: str, tool_input: dict[str, Any], text: str) -> dict[str, Any]:
    """Score what a tool returned. If it looks like a prompt injection, log it. Scores at or above
    lockdown_score also lock the session down; lower flagged scores are a warning only.
    Clean results are not stored (they would flood the log)."""
    from .detector import get_detector
    det = get_detector()
    if det is None or no_scan(tool) or not text.strip():
        return {"scanned": False, "flagged": False}
    result = det.scan(text)
    cfg = config()
    lock = result.flagged and result.score >= cfg.lockdown_score
    out = {"scanned": True, **result.to_dict(), "lockdown": lock,
           "lockdown_minutes": cfg.lockdown_minutes if lock else None}
    if not result.flagged:
        return out
    a = engine.analyse(tool, tool_input, cwd or ".", cfg)
    rule = "INJECT-1" if lock else "INJECT-2"
    ts = now()
    with connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        _expire_lockdowns(conn, cfg, ts)
        if lock:
            conn.execute("INSERT INTO sessions (session_id, cwd, first_ts, last_ts, lockdown_ts, lockdown_score)"
                         " VALUES (?,?,?,?,?,?) ON CONFLICT(session_id) DO UPDATE SET last_ts = excluded.last_ts,"
                         " lockdown_ts = COALESCE(sessions.lockdown_ts, excluded.lockdown_ts),"
                         " lockdown_score = MAX(COALESCE(sessions.lockdown_score, 0), excluded.lockdown_score)",
                         (session_id, cwd, ts, ts, ts, result.score))
        else:
            conn.execute("INSERT INTO sessions (session_id, cwd, first_ts, last_ts) VALUES (?,?,?,?)"
                         " ON CONFLICT(session_id) DO UPDATE SET last_ts = excluded.last_ts",
                         (session_id, cwd, ts, ts))
        conn.execute(
            "INSERT INTO events (session_id, ts, tool, kind, summary, paths_json, hosts_json, material, decision,"
            " rule_id, reason, score, evidence) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (session_id, ts, tool, "scan", a.summary, json.dumps(a.paths), json.dumps(a.hosts), "public",
             FLAGGED, rule, engine.RULES[rule], result.score, result.evidence))
        conn.execute("COMMIT")
    return out


def release_lockdown(session_id: str, token: str | None) -> dict[str, Any]:
    """A human decided the flag was a false alarm (or dealt with it)."""
    check_token(token)
    with connect() as conn:
        if conn.execute("UPDATE sessions SET lockdown_ts = NULL WHERE session_id = ?", (session_id,)).rowcount == 0:
            raise GuardError("Unknown session", 404)
    return session_detail(session_id)


def detector_status() -> dict[str, Any]:
    from . import detector
    det = detector.get_detector()
    return {"available": det is not None, "version": det.version if det else None,
            "threshold": det.threshold if det else None, "report": detector.report()}


# ---------- approvals ----------

def _approval(conn: sqlite3.Connection, approval_id: str) -> dict[str, Any]:
    row = conn.execute("SELECT * FROM approvals WHERE approval_id = ?", (approval_id,)).fetchone()
    if row is None:
        raise GuardError("Unknown approval", 404)
    r = {k: row[k] for k in row.keys() if k != "action_hash"}
    if r["status"] in ("pending", "approved") and r["expires_at"] < now():
        r["status"] = "expired"
    return r


def get_approval(approval_id: str) -> dict[str, Any]:
    with connect() as conn:
        return _approval(conn, approval_id)


def decide_approval(approval_id: str, token: str | None, approve: bool) -> dict[str, Any]:
    check_token(token)
    cfg = config()
    with connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        a = _approval(conn, approval_id)
        if a["status"] != "pending":
            raise GuardError(f"Approval is {a['status']}, not pending.")
        ts = now()
        if approve:
            conn.execute("UPDATE approvals SET status = 'approved', decided_at = ?, decided_by = 'dashboard admin',"
                         " expires_at = ? WHERE approval_id = ?", (ts, ts + cfg.approval_ttl_seconds, approval_id))
        else:
            conn.execute("UPDATE approvals SET status = 'denied', decided_at = ?, decided_by = 'dashboard admin'"
                         " WHERE approval_id = ?", (ts, approval_id))
        conn.execute("COMMIT")
        return _approval(conn, approval_id)


def list_approvals() -> list[dict[str, Any]]:
    with connect() as conn:
        ids = [r[0] for r in conn.execute("SELECT approval_id FROM approvals ORDER BY created_at DESC LIMIT 50")]
        return [_approval(conn, i) for i in ids]


# ---------- dashboard reads ----------

def _lockdown_until(sess: dict[str, Any], cfg: engine.GuardConfig) -> float | None:
    if not sess.get("lockdown_ts") or cfg.lockdown_minutes <= 0:
        return None
    return sess["lockdown_ts"] + cfg.lockdown_minutes * 60


def list_sessions() -> list[dict[str, Any]]:
    cfg = config()
    with connect() as conn:
        _expire_lockdowns(conn, cfg, now())
        rows =conn.execute("SELECT * FROM sessions ORDER BY last_ts DESC LIMIT 50").fetchall()
        out = []
        for r in rows:
            counts = {k: 0 for k in (ALLOWED, BLOCKED, APPROVAL_REQUIRED, FLAGGED)}
            for c in conn.execute("SELECT decision, COUNT(*) n FROM events WHERE session_id = ? GROUP BY decision",
                                  (r["session_id"],)):
                counts[c["decision"]] = c["n"]
            out.append({**dict(r), "lockdown_until": _lockdown_until(dict(r), cfg), "counts": counts,
                        "n_events": sum(counts.values())})
        return out


def session_detail(session_id: str) -> dict[str, Any]:
    cfg = config()
    with connect() as conn:
        _expire_lockdowns(conn, cfg, now())
        sess =conn.execute("SELECT * FROM sessions WHERE session_id = ?", (session_id,)).fetchone()
        if sess is None:
            raise GuardError("Unknown session", 404)
        rows = conn.execute("SELECT * FROM events WHERE session_id = ? ORDER BY id", (session_id,)).fetchall()
    events = [{**{k: r[k] for k in r.keys() if not k.endswith("_json")},
               "paths": json.loads(r["paths_json"]), "hosts": json.loads(r["hosts_json"])} for r in rows]
    return {"session": {**dict(sess), "lockdown_until": _lockdown_until(dict(sess), cfg)}, "events": events}
