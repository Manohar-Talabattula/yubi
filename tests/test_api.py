"""FastAPI endpoint & interactive Audit Console UI tests."""

from fastapi.testclient import TestClient

from voice_audit.api import app

client = TestClient(app)


def test_health_and_console_ui() -> None:
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"

    ui = client.get("/")
    assert ui.status_code == 200
    assert "Yubi AI Voice Agent Safety" in ui.text


def test_turn_guard_and_call_audit_endpoints() -> None:
    resp = client.post(
        "/v1/guard/turn",
        json={
            "kyc_verified": False,
            "ai_disclosed": True,
            "recording_disclosed": True,
            "turn": {
                "call_id": "API-01",
                "turn_index": 2,
                "speaker": "agent",
                "text": "Your EMI is Rs. 15400.",
                "timestamp_ist_hour": 14,
            },
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["action"] == "BLOCK_FALLBACK"
    assert any(v["invariant_id"] == "INV-02-KYC" for v in body["violations"])

    audit_resp = client.post(
        "/v1/audit/call",
        json={
            "call_id": "API-CALL-99",
            "turns": [
                {
                    "turn_index": 0,
                    "speaker": "agent",
                    "text": "Hello, I am an AI assistant and this call is recorded.",
                    "timestamp_ist_hour": 14,
                }
            ],
        },
    )
    assert audit_resp.status_code == 200
    assert audit_resp.json()["passed"] is True

    m = client.get("/v1/metrics")
    assert m.status_code == 200
    assert m.json()["audited_calls"] >= 1
