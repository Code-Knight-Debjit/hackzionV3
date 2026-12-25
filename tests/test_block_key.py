"""Run from the repository root: python -m pytest tests"""

import pytest
from fastapi.testclient import TestClient

from api import main

BODY = {"ip": "203.0.113.7"}


@pytest.fixture
def blocked(monkeypatch):
    """Set a key and record blocks instead of writing them to the database."""
    ips = []

    async def record(ip, reason):
        ips.append(ip)

    monkeypatch.setattr(main, "block_ip", record)
    monkeypatch.setattr(main, "GATEWAY_URL", "http://127.0.0.1:1")
    monkeypatch.setattr(main, "BLOCK_API_KEY", "right-key")
    return ips


@pytest.fixture
def client(blocked):
    return TestClient(main.app)


@pytest.mark.parametrize("headers", [
    {}, {"X-API-Key": ""}, {"X-API-Key": "wrong"}, {"X-API-Key": "wr\u00f6ng".encode()},
])
def test_block_without_the_right_key_is_refused(client, blocked, headers):
    r = client.post("/api/action/block", json=BODY, headers=headers)
    assert r.status_code == 401
    assert blocked == []


def test_block_with_the_right_key_works(client, blocked):
    r = client.post("/api/action/block", json=BODY, headers={"X-API-Key": "right-key"})
    assert r.status_code == 200
    assert blocked == ["203.0.113.7"]


def test_block_is_off_when_no_key_is_set(client, blocked, monkeypatch):
    monkeypatch.setattr(main, "BLOCK_API_KEY", "")
    r = client.post("/api/action/block", json=BODY, headers={"X-API-Key": ""})
    assert r.status_code == 503
    assert blocked == []
