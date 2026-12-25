"""Run from the repository root: python -m pytest tests"""

import httpx
import pytest
from fastapi.testclient import TestClient

from gateway import risk_engine, router
from gateway.main import app

ATTACKER = {"X-Forwarded-For": "203.0.113.7"}


@pytest.fixture
def upstream(monkeypatch):
    """Replace the other services with a stub that records what reaches them."""
    calls = []

    def handle(request):
        calls.append(request)
        return httpx.Response(200, json={"host": request.url.host})

    monkeypatch.setattr(
        router, "_client", httpx.AsyncClient(transport=httpx.MockTransport(handle))
    )
    risk_engine.risk_store.clear()
    return calls


@pytest.fixture
def client(upstream):
    return TestClient(app)


def test_escalation_sends_attacker_to_honeypot(client, upstream):
    before = client.get("/", headers=ATTACKER)
    assert before.json() == {"host": "backend"}

    r = client.post("/risk/escalate", json={"ip": "203.0.113.7", "increment": 30})
    assert r.json() == {"status": "escalated", "ip": "203.0.113.7"}
    assert client.get("/risk/store").json()["203.0.113.7"]["score"] >= 30

    after = client.get("/", headers=ATTACKER)
    assert after.headers["X-Route-Decision"] == "honeypot"
    assert after.json() == {"host": "honeypot"}
    # The escalation itself was handled by the gateway, not forwarded.
    assert [c.url.path for c in upstream] == ["/", "/"]


def test_escalation_leaves_other_visitors_alone(client):
    client.post("/risk/escalate", json={"ip": "203.0.113.7"})
    r = client.get("/", headers={"X-Forwarded-For": "198.51.100.1"})
    assert r.json() == {"host": "backend"}


@pytest.mark.parametrize("method, path, host", [
    ("GET", "/api/attacks", "ai_analyzer"),
    ("GET", "/api/attacks/live", "ai_analyzer"),
    ("GET", "/api/attacks/some-session", "api"),
    ("GET", "/api/alerts", "api"),
    ("GET", "/api/stats", "api"),
    ("POST", "/api/action/block", "api"),
    ("GET", "/api/unknown", "backend"),
])
def test_api_routes_reach_their_service(client, method, path, host):
    body = {"ip": "203.0.113.7"} if method == "POST" else None
    assert client.request(method, path, json=body).json() == {"host": host}


def test_health_is_answered_by_the_gateway(client, upstream):
    assert client.get("/health").json() == {"status": "ok", "service": "gateway"}
    assert upstream == []
