"""FastAPI server: the API the hook and dashboard use, plus the built dashboard at /.

Start it with `agent-guard serve` (binds to 127.0.0.1 only).
"""

from __future__ import annotations

import os
import tempfile
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Any

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import __version__, demo, engine, service

STATIC_DIR = Path(__file__).resolve().parent / "static"


@asynccontextmanager
async def lifespan(_: FastAPI):
    if demo.ENABLED:
        # Fresh, throwaway state for every start of the public demo.
        os.environ["AGENT_GUARD_HOME"] = tempfile.mkdtemp(prefix="agent-guard-home-")
        service._config = None
    service.init()
    if demo.ENABLED:
        demo.seed_replay()
        from .detector import get_detector
        if (det := get_detector()) is not None:
            det.explain("warm-up")  # build the feature-name table now, not on the first visitor's request
    yield


app = FastAPI(title="Agent Guard", version=__version__, lifespan=lifespan)


# In the public demo, nothing that changes state is reachable: no hook API, no approvals.
DEMO_BLOCKED = ("/api/check", "/api/scan", "/approve", "/deny", "/release")


@app.middleware("http")
async def demo_read_only(request: Request, call_next):
    if demo.ENABLED and request.method != "GET" and request.url.path.endswith(DEMO_BLOCKED):
        return JSONResponse(status_code=403, content={"detail": "Disabled in the public demo. "
                            "Install Agent Guard locally to protect your own Claude Code sessions."})
    return await call_next(request)


@app.exception_handler(service.GuardError)
async def guard_error(_, exc: service.GuardError):
    return JSONResponse(status_code=exc.code, content={"detail": str(exc)})


class HookCheck(BaseModel):
    """What the Claude Code PreToolUse hook sends (a subset of Claude Code's hook input)."""
    session_id: Annotated[str, Field(min_length=1, max_length=200)]
    cwd: Annotated[str, Field(max_length=4000)] = ""
    tool_name: Annotated[str, Field(min_length=1, max_length=200)]
    tool_input: dict[str, Any] = {}


class HookScan(HookCheck):
    """What the PostToolUse hook sends: the same call, plus the text the tool returned."""
    text: Annotated[str, Field(max_length=400_000)] = ""


class DemoText(BaseModel):
    text: Annotated[str, Field(min_length=1, max_length=demo.MAX_DEMO_CHARS)]


@app.get("/api/demo")
def demo_info() -> dict[str, Any]:
    return {"enabled": demo.ENABLED, "repo_url": demo.REPO_URL, "presets": demo.PRESETS,
            "max_chars": demo.MAX_DEMO_CHARS}


@app.post("/api/demo/analyze")
def demo_analyze(req: DemoText, request: Request) -> dict[str, Any]:
    """Run pasted text through every stage: clean-up, chunks, features, score, then the simulation."""
    from .detector import get_detector
    t_start = time.perf_counter()
    client = request.client.host if request.client else "?"
    used = demo.request_count(request.headers.get("x-forwarded-for", client).split(",")[0].strip(), record=True)
    if used < 0:
        raise HTTPException(429, "Too many requests. Try again in a minute.")
    det = get_detector()
    if det is None:
        raise HTTPException(503, "The detector model isn't available on this server.")
    t0 = time.perf_counter()
    explained = det.explain(req.text)
    ms = (time.perf_counter() - t0) * 1000
    t1 = time.perf_counter()
    sim = demo.simulate("https://docs.example.org/pasted-page", explained["flagged"], explained["score"])
    sim_ms = (time.perf_counter() - t1) * 1000
    import platform

    import sklearn
    trace = {
        "request": {"method": "POST", "path": "/api/demo/analyze", "chars": len(req.text)},
        "rate_limit": {"used": used, "limit": demo.RATE_LIMIT[0], "window_s": int(demo.RATE_LIMIT[1])},
        "timings_ms": {**explained["timings_ms"], "simulate": round(sim_ms, 2),
                       "total": round((time.perf_counter() - t_start) * 1000, 2)},
        "server": {"python": platform.python_version(), "scikit_learn": sklearn.__version__,
                   "agent_guard": __version__, "os": platform.system()},
    }
    lockdown_score = engine.load_config(engine.DEFAULT_CONFIG_PATH).lockdown_score
    return {"explain": explained, "latency_ms": round(ms, 1), "simulation": sim, "trace": trace,
            "lockdown_score": lockdown_score}


@app.get("/api/health")
def health() -> dict[str, Any]:
    return {"status": "ok", "version": __version__}


@app.post("/api/check")
def check(req: HookCheck) -> dict[str, Any]:
    """Called by the hook before every tool call."""
    return service.check(req.session_id, req.cwd, req.tool_name, req.tool_input)


@app.post("/api/scan")
def scan(req: HookScan) -> dict[str, Any]:
    """Called by the hook after every tool call: ML prompt-injection scan of what the AI read."""
    return service.scan(req.session_id, req.cwd, req.tool_name, req.tool_input, req.text)


@app.get("/api/detector")
def detector() -> dict[str, Any]:
    """Model status plus the full evaluation report (what the Evaluation tab shows)."""
    return service.detector_status()


@app.post("/api/sessions/{session_id}/release")
def release(session_id: str, x_admin_token: str | None = Header(None)) -> dict[str, Any]:
    return service.release_lockdown(session_id, x_admin_token)


@app.get("/api/status")
def status() -> dict[str, Any]:
    cfg = service.config()
    return {"version": __version__, "allow_hosts": cfg.allow_hosts, "private_patterns": cfg.private,
            "internal_patterns": cfg.internal, "public_patterns": cfg.public, "default": cfg.default,
            "private_read": cfg.private_read, "approval_wait_seconds": cfg.approval_wait_seconds,
            "approval_ttl_seconds": cfg.approval_ttl_seconds, "config_file": str(service.config_path()),
            "token_file": str(service.token_path()), "rules": engine.RULES}


@app.get("/api/sessions")
def sessions() -> list[dict[str, Any]]:
    return service.list_sessions()


@app.get("/api/sessions/{session_id}")
def session(session_id: str) -> dict[str, Any]:
    return service.session_detail(session_id)


@app.get("/api/approvals")
def approvals() -> list[dict[str, Any]]:
    return service.list_approvals()


@app.get("/api/approvals/{approval_id}")
def approval(approval_id: str) -> dict[str, Any]:
    return service.get_approval(approval_id)


@app.post("/api/approvals/{approval_id}/approve")
def approve(approval_id: str, x_admin_token: str | None = Header(None)) -> dict[str, Any]:
    return service.decide_approval(approval_id, x_admin_token, approve=True)


@app.post("/api/approvals/{approval_id}/deny")
def deny(approval_id: str, x_admin_token: str | None = Header(None)) -> dict[str, Any]:
    return service.decide_approval(approval_id, x_admin_token, approve=False)


# ---------- the dashboard ----------

if (STATIC_DIR / "index.html").is_file():
    app.mount("/assets", StaticFiles(directory=STATIC_DIR / "assets"), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    def spa(path: str):
        if path.startswith("api/"):
            raise HTTPException(404)
        file = (STATIC_DIR / path).resolve()
        if path and file.is_file() and STATIC_DIR.resolve() in file.parents:
            return FileResponse(file)
        return FileResponse(STATIC_DIR / "index.html")
