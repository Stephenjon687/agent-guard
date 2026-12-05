import socket
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from agent_guard import service  # noqa: E402


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    """Every test gets its own ~/.agent-guard: config, database and admin token."""
    monkeypatch.setenv("AGENT_GUARD_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(service, "_config", None)
    service.init()


@pytest.fixture()
def clock(monkeypatch):
    """A fake clock tests can move forward: clock.advance(seconds)."""
    class Clock:
        t = 1_800_000_000.0

        def advance(self, seconds: float) -> None:
            self.t += seconds

    c = Clock()
    monkeypatch.setattr(service, "now", lambda: c.t)
    return c


@pytest.fixture()
def client():
    from fastapi.testclient import TestClient

    from agent_guard.app import app
    with TestClient(app) as c:
        yield c


@pytest.fixture()
def server():
    import uvicorn

    from agent_guard.app import app
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    while not srv.started:
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}"
    srv.should_exit = True
    t.join(5)
