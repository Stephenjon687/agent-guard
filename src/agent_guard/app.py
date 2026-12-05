"""FastAPI server: the API the hook and dashboard use, plus the built dashboard at /.

Start it with `agent-guard serve` (binds to 127.0.0.1 only).
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Any

from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import __version__, engine, service

STATIC_DIR = Path(__file__).resolve().parent / "static"


@asynccontextmanager
async def lifespan(_: FastAPI):
    service.init()
    yield


app = FastAPI(title="Agent Guard", version=__version__, lifespan=lifespan)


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
