import json
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.config import Settings  # noqa: E402
from app.main import create_app  # noqa: E402

KEY = "test-key"


def sample(ip="10.0.0.5"):
    return {
        "agent_version": "1.0.0",
        "hostname": "srv-test",
        "ip_address": ip,
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "os": {"name": "Ubuntu", "version": "22.04", "kernel": "6.5", "platform": "Linux"},
        "processor": {"model": "Intel Xeon", "architecture": "x86_64",
                      "physical_cores": 2, "logical_cores": 4,
                      "frequency_mhz": 2400.0, "usage_percent": 3.1},
        "sessions": [{"username": "matias", "terminal": "pts/0", "host": "1.2.3.4",
                      "started_at": "2026-12-17T10:00:00+00:00"}],
        "processes": [{"pid": 1, "name": "systemd", "username": "root", "status": "sleeping"},
                      {"pid": 42, "name": "sshd", "username": "root", "status": "sleeping"}],
    }


@pytest.fixture
def ctx(tmp_path):
    s = Settings(data_dir=tmp_path, db_path=tmp_path / "t.db", api_key=KEY, trust_agent_ip=True)
    with TestClient(create_app(s)) as c:
        yield c, s


H = {"X-API-Key": KEY}


def test_rejects_without_key(ctx):
    c, _ = ctx
    assert c.post("/api/v1/reports", json=sample()).status_code == 401
    assert c.get("/api/v1/servers/10.0.0.5", headers={"X-API-Key": "bad"}).status_code == 401


def test_store_and_query(ctx):
    c, s = ctx
    r = c.post("/api/v1/reports", json=sample(), headers=H)
    assert r.status_code == 201
    today = datetime.now(timezone.utc).date().isoformat()
    assert r.json()["file"] == f"10.0.0.5_{today}.json"

    data = json.loads((s.data_dir / f"10.0.0.5_{today}.json").read_text())
    assert data[0]["hostname"] == "srv-test" and len(data[0]["processes"]) == 2

    q = c.get("/api/v1/servers/10.0.0.5", headers=H).json()
    assert q["latest"]["os"]["name"] == "Ubuntu"
    assert q["available_dates"] == [today]


def test_same_day_appends(ctx):
    c, _ = ctx
    c.post("/api/v1/reports", json=sample(), headers=H)
    c.post("/api/v1/reports", json=sample(), headers=H)
    q = c.get("/api/v1/servers/10.0.0.5?history=true", headers=H).json()
    assert q["reports_in_file"] == 2 and len(q["reports"]) == 2


def test_normalized_db(ctx):
    c, s = ctx
    c.post("/api/v1/reports", json=sample(), headers=H)
    con = sqlite3.connect(s.db_path)
    assert con.execute("SELECT COUNT(*) FROM servers").fetchone()[0] == 1
    assert con.execute("SELECT COUNT(*) FROM processes").fetchone()[0] == 2
    assert con.execute("SELECT username FROM sessions").fetchone()[0] == "matias"
    assert c.get("/api/v1/servers", headers=H).json()[0]["reports"] == 1


def test_invalid_inputs(ctx):
    c, _ = ctx
    # path traversal / IP inválida
    assert c.get("/api/v1/servers/..%2F..%2Fetc", headers=H).status_code in (404, 422)
    assert c.get("/api/v1/servers/not-an-ip", headers=H).status_code == 422
    bad = sample(ip="../../etc/passwd")
    assert c.post("/api/v1/reports", json=bad, headers=H).status_code == 422
    assert c.get("/api/v1/servers/10.9.9.9", headers=H).status_code == 404


def test_ipv6_filename(ctx):
    c, _ = ctx
    r = c.post("/api/v1/reports", json=sample(ip="2001:db8::1"), headers=H)
    assert r.json()["file"].startswith("2001-db8--1_")
    assert c.get("/api/v1/servers/2001:db8::1", headers=H).status_code == 200


def test_agent_payload_is_accepted(ctx):
    """El JSON que genera el agente real en esta máquina pasa la validación."""
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "agent"))
    import agent  # noqa: PLC0415

    c, _ = ctx
    payload = json.loads(json.dumps(agent.build_report("http://127.0.0.1:8000")))
    assert c.post("/api/v1/reports", json=payload, headers=H).status_code == 201
