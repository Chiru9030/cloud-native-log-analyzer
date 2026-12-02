from __future__ import annotations

from fastapi.testclient import TestClient

from app.api import create_app
from app.config import Settings
from app.siem_rules import LogCorrelator
from app.storage import SIEMStore


def _build_settings(tmp_path) -> Settings:
    return Settings(
        host="127.0.0.1",
        port=8000,
        data_dir=str(tmp_path),
        siem_api_key="test-siem-shipper-key-32-chars!!",
        session_secret="test-siem-hmac-secret-32-chars!!",
        alert_webhook_url="",
        bruteforce_burst_threshold=3,
        rate_limit_rpm=120,
        log_level="WARNING",
        app_base_url="",
    )


def test_correlator_detects_sqli_iam_and_bruteforce_burst():
    corr = LogCorrelator(burst_threshold=3, burst_window_sec=30)
    sqli = corr.evaluate(service="db-proxy", source_ip="10.0.0.5", message="SQL syntax near UNION SELECT users")
    assert any(a["rule_id"] == "SIEM-SQLI" for a in sqli)

    # Burst correlation triggers on 3rd failed auth from same IP
    assert len(corr.evaluate(service="auth", source_ip="203.0.113.8", message="login failed for alice")) == 1
    assert len(corr.evaluate(service="auth", source_ip="203.0.113.8", message="login failed for alice")) == 1
    third = corr.evaluate(service="auth", source_ip="203.0.113.8", message="login failed for alice")
    assert any(a["rule_id"] == "SIEM-CRED-STUFFING-BURST" for a in third)


def test_siem_api_auth_ingest_triage_and_sqlite_durability(tmp_path):
    cfg = _build_settings(tmp_path)
    app = create_app(cfg)
    client = TestClient(app)

    h = client.get("/readyz")
    assert h.status_code == 200
    assert h.headers["x-frame-options"] == "DENY"
    assert h.headers["x-content-type-options"] == "nosniff"

    assert client.get("/api/dashboard/alerts").status_code == 401

    auth = client.post("/api/auth/session", json={"api_key": cfg.siem_api_key})
    assert auth.status_code == 200
    headers = {"Authorization": f"Bearer {auth.json()['token']}"}

    ing = client.post(
        "/api/ingest",
        headers=headers,
        json={"service": "edge", "source_ip": "198.51.100.42", "level": "ERROR", "message": "AssumeRole PrivilegeEscalation attempt"},
    )
    assert ing.status_code == 201
    alert_id = ing.json()["alerts"][0]["id"]

    ack = client.patch(f"/api/dashboard/alerts/{alert_id}", headers=headers, json={"status": "ACKNOWLEDGED"})
    assert ack.status_code == 200
    assert ack.json()["status"] == "ACKNOWLEDGED"

    app.state.store.close()
    reopened = SIEMStore(str(tmp_path))
    assert reopened.stats()["total_alerts"] == 1
    assert reopened.stats()["open_alerts"] == 0
    reopened.close()
