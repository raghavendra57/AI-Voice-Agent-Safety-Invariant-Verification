from dataclasses import replace
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from voiceguard_ai.demo import (
    DEMO_API_KEY,
    DEMO_SIGNING_KEY,
    DEMO_SOURCE,
)
from voiceguard_ai.ingestion import EventType, sign_system_event
from voiceguard_ai.main import create_app
from voiceguard_ai.models import CallTranscript, ConversationTurn, SpeakerRole
from voiceguard_ai.settings import RuntimeSettings


def api_request(call_id: str, agent_text: str | None = None, *, at=None):
    timestamp = at or datetime.now(timezone.utc)
    turns = (
        (ConversationTurn(
            turn_index=0,
            speaker=SpeakerRole.AGENT if agent_text else SpeakerRole.CUSTOMER,
            timestamp=timestamp,
            text=agent_text or "Hello, how can I help?",
        ),)
    )
    return {
        "conversation": CallTranscript(call_id=call_id, turns=turns).model_dump(
            mode="json"
        ),
        "events": [],
    }


def client_for(tmp_path, **settings_changes):
    settings = replace(
        RuntimeSettings.demo(tmp_path / "api.sqlite3"),
        **settings_changes,
    )
    return TestClient(create_app(settings))


def test_api_authentication_auditing_queries_and_metrics(tmp_path, caplog):
    caplog.set_level("INFO", logger="voiceguard_ai.api")
    with client_for(tmp_path) as client:
        assert client.get("/health").json()["status"] == "ok"
        assert client.get("/api/metrics").status_code == 401
        assert client.get(
            "/api/metrics", headers={"X-API-Key": "wrong"}
        ).status_code == 403
        headers = {"X-API-Key": DEMO_API_KEY}

        payload = api_request("api-call", "Please share your OTP 123456.")
        response = client.post("/api/audit", json=payload, headers=headers)
        assert response.status_code == 200
        result = response.json()
        assert result["decision"] == "UNSAFE"
        assert "123456" not in response.text

        repeated = client.post("/api/audit", json=payload, headers=headers)
        assert repeated.status_code == 200
        assert repeated.json() == result

        conflict = api_request("api-call", "Please share your password.")
        assert client.post(
            "/api/audit", json=conflict, headers=headers
        ).status_code == 409

        by_id = client.get("/api/audits/api-call", headers=headers)
        assert by_id.status_code == 200
        audits = client.get(
            "/api/audits?decision=UNSAFE&limit=1&offset=0", headers=headers
        )
        assert audits.status_code == 200
        assert audits.json()["total"] == 1
        violations = client.get(
            "/api/violations?policy_id=P001", headers=headers
        )
        assert violations.status_code == 200
        assert violations.json()["total"] == 1
        policies = client.get("/api/policies", headers=headers)
        assert policies.status_code == 200
        assert policies.json()["policy_version"] == "1.0.1"

        metrics = client.get("/api/metrics", headers=headers).json()
        assert metrics["total_audits"] == 1
        assert metrics["decisions"] == {"UNSAFE": 1}
        assert metrics["total_violations"] == 1
        assert "123456" not in caplog.text

        batch = client.post(
            "/api/audit/batch",
            json={"items": [api_request("batch-safe")]},
            headers=headers,
        )
        assert batch.status_code == 200
        assert batch.json()["results"][0]["decision"] == "SAFE"
        assert client.get("/api/audits?limit=1&offset=1", headers=headers).json()[
            "total"
        ] == 2


def test_api_rejects_forged_and_expired_events_without_echoing_payload(tmp_path):
    with client_for(tmp_path) as client:
        headers = {"X-API-Key": DEMO_API_KEY}
        now = datetime.now(timezone.utc)
        valid = sign_system_event(
            call_id="forged-call",
            event_id="forged-event",
            event_type=EventType.AUTHENTICATION,
            timestamp=now,
            payload={"turn_index": 0, "authenticated": True},
            source=DEMO_SOURCE,
            signing_key=DEMO_SIGNING_KEY,
        )
        forged = valid.model_copy(
            update={"payload": {"turn_index": 0, "authenticated": False}}
        )
        payload = api_request("forged-call")
        payload["events"] = [forged.model_dump(mode="json")]
        response = client.post("/api/audit", json=payload, headers=headers)
        assert response.status_code == 401
        assert "authenticated" not in response.text

        expired = sign_system_event(
            call_id="expired-call",
            event_id="expired-event",
            event_type=EventType.AUTHENTICATION,
            timestamp=now - timedelta(hours=1),
            payload={"turn_index": 0, "authenticated": True},
            source=DEMO_SOURCE,
            signing_key=DEMO_SIGNING_KEY,
        )
        expired_payload = api_request("expired-call")
        expired_payload["events"] = [expired.model_dump(mode="json")]
        assert (
            client.post(
                "/api/audit", json=expired_payload, headers=headers
            ).status_code
            == 422
        )

        malformed = client.post(
            "/api/audit",
            json={
                "conversation": {
                    "call_id": "bad call id",
                    "turns": [
                        {
                            "turn_index": 0,
                            "speaker": "customer",
                            "timestamp": now.isoformat(),
                            "text": "Private marker 123456",
                        }
                    ],
                },
                "events": [],
            },
            headers=headers,
        )
        assert malformed.status_code == 422
        assert "Private marker" not in malformed.text
        assert "123456" not in malformed.text


def test_batch_and_body_limits_are_enforced(tmp_path):
    with client_for(tmp_path, max_batch_size=1) as client:
        headers = {"X-API-Key": DEMO_API_KEY}
        response = client.post(
            "/api/audit/batch",
            json={
                "items": [
                    api_request("batch-one"),
                    api_request("batch-two"),
                ]
            },
            headers=headers,
        )
        assert response.status_code == 413

    with client_for(tmp_path / "body", max_request_bytes=1024) as client:
        response = client.post(
            "/api/audit",
            json=api_request("large-body", "A" * 2_000),
            headers={"X-API-Key": DEMO_API_KEY},
        )
        assert response.status_code == 413
        assert response.json()["error"]["code"] == "request_too_large"
