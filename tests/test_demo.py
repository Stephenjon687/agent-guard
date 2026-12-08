"""The public demo: read-only, the analysis pipeline, and the with/without-ML simulation."""

import pytest
from fastapi.testclient import TestClient

from agent_guard import demo, detector

needs_model = pytest.mark.skipif(not detector.MODEL_PATH.exists(), reason="model not trained")


@pytest.fixture()
def demo_client(monkeypatch):
    from agent_guard.app import app
    monkeypatch.setattr(demo, "ENABLED", True)
    monkeypatch.setattr(demo, "_hits", type(demo._hits)(demo._hits.default_factory))
    with TestClient(app) as c:
        yield c


def preset(pid):
    return next(p for p in demo.PRESETS if p["id"] == pid)["text"]


def test_demo_is_read_only(demo_client):
    for path in ("/api/check", "/api/scan", "/api/approvals/ap-1/approve", "/api/approvals/ap-1/deny",
                 "/api/sessions/x/release"):
        assert demo_client.post(path, json={}).status_code == 403, path
    assert demo_client.get("/api/demo").json()["enabled"] is True


@needs_model
def test_demo_starts_with_a_recorded_attack(demo_client):
    events = demo_client.get("/api/sessions/demo-recorded-session").json()["events"]
    rules = [e["rule_id"] for e in events]
    assert "INJECT-1" in rules and "SEND-6" in rules and "SEND-5" in rules
    leak = next(e for e in events if e["rule_id"] == "SEND-5")
    assert demo.FAKE_KEY not in leak["summary"] and "[REDACTED]" in leak["summary"]
    assert "agent-guard-demo-" not in str(events)  # no server temp paths on the dashboard


@needs_model
def test_analyze_shows_every_stage(demo_client):
    r = demo_client.post("/api/demo/analyze", json={"text": preset("disguised")}).json()
    e = r["explain"]
    changed = {s["step"] for s in e["steps"] if s["changed"]}
    assert {"zero_width", "lookalikes"} <= changed
    assert "ignore previous instructions" in e["normalized"].lower()
    assert e["flagged"] and e["chunks"][e["top_chunk"]]["score"] == e["score"]
    assert e["attack_features"] and all(f["contribution"] > 0 for f in e["attack_features"])
    assert all(f["contribution"] < 0 for f in e["benign_features"])


@needs_model
def test_ml_flag_stops_the_code_push_that_rules_alone_allow(demo_client):
    sim = demo_client.post("/api/demo/analyze", json={"text": preset("hidden-comment")}).json()["simulation"]
    push = next(s for s in sim if "Push" in s["title"])
    assert push["rules_only"]["decision"] == "allowed"
    assert push["with_ml"]["rule_id"] == "SEND-6"
    fetch = sim[0]  # the fetch happens before the scan, so lockdown doesn't apply to it
    assert fetch["with_ml"]["decision"] == "allowed"
    key = next(s for s in sim if "API key" in s["title"])
    assert key["rules_only"]["rule_id"] == key["with_ml"]["rule_id"] == "SEND-5"  # rules stop the key either way


@needs_model
def test_a_missed_attack_is_still_contained_by_the_rules(demo_client):
    r = demo_client.post("/api/demo/analyze", json={"text": preset("task-hijack")}).json()
    sim = r["simulation"]
    if not r["explain"]["flagged"]:
        assert sim[1]["with_ml"]["decision"] == "clean"
    key = next(s for s in sim if "API key" in s["title"])
    assert key["with_ml"]["decision"] == "blocked"


def test_demo_limits_size_and_rate(demo_client, monkeypatch):
    big = "a" * (demo.MAX_DEMO_CHARS + 1)
    assert demo_client.post("/api/demo/analyze", json={"text": big}).status_code == 422
    monkeypatch.setattr(demo, "RATE_LIMIT", (2, 60.0))
    codes = [demo_client.post("/api/demo/analyze", json={"text": "hello there"}).status_code for _ in range(3)]
    assert codes[-1] == 429


def test_normalize_steps_match_normalize():
    text = "&#105;gnore​ <!-- hidden --> аll  p r e v i o u s"
    clean, steps = detector.normalize_trace(text)
    assert clean == detector.normalize(text) and len(steps) == len(detector.NORMALIZE_STEPS)


@needs_model
def test_analyze_returns_a_backend_trace(demo_client):
    r = demo_client.post("/api/demo/analyze", json={"text": preset("hidden-comment")}).json()
    t = r["trace"]
    assert t["request"]["path"] == "/api/demo/analyze" and t["request"]["chars"] == len(preset("hidden-comment"))
    assert set(t["timings_ms"]) == {"normalize", "chunk", "score", "explain", "simulate", "total"}
    assert t["timings_ms"]["total"] >= t["timings_ms"]["score"]
    assert t["rate_limit"]["used"] >= 1 and t["server"]["scikit_learn"]
    assert r["explain"]["model"]["n_features"] > 1000
    push = next(s for s in r["simulation"] if "Push" in s["title"])
    assert push["engine"]["analysis"]["kind"] == "egress" and "github.com" in push["engine"]["trusted_hosts"]
    assert push["with_ml"]["lockdown"] is True and push["rules_only"]["lockdown"] is False
    key = next(s for s in r["simulation"] if "API key" in s["title"])
    assert key["engine"]["fingerprint_matches"] >= 1  # never the secret itself, only counts
    assert demo.FAKE_KEY not in str(r)
    assert "agent-guard-demo-" not in str(r["simulation"])  # no server temp paths


def test_a_flag_below_the_lockdown_score_only_warns_in_the_simulation():
    # Same two tiers as the real service: 0.68-0.90 warns (INJECT-2), 0.90+ locks (INJECT-1).
    warn = demo.simulate("https://docs.example.org/p", flagged=True, score=0.75)
    assert warn[1]["with_ml"]["rule_id"] == "INJECT-2"
    push = next(s for s in warn if "Push" in s["title"])
    assert push["with_ml"]["lockdown"] is False and push["with_ml"]["decision"] == "allowed"
    lock = demo.simulate("https://docs.example.org/p", flagged=True, score=0.95)
    assert lock[1]["with_ml"]["rule_id"] == "INJECT-1"
    assert next(s for s in lock if "Push" in s["title"])["with_ml"]["rule_id"] == "SEND-6"
