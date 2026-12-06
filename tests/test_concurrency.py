import asyncio
from datetime import datetime, timezone

from httpx import ASGITransport, AsyncClient

from voiceguard_ai.main import create_app
from voiceguard_ai.models import CallTranscript, ConversationTurn, SpeakerRole
from voiceguard_ai.settings import RuntimeSettings


def audit_payload(call_id: str, agent_text: str):
    transcript = CallTranscript(
        call_id=call_id,
        turns=(
            ConversationTurn(
                turn_index=0,
                speaker=SpeakerRole.AGENT,
                timestamp=datetime.now(timezone.utc),
                text=agent_text,
            ),
        ),
    )
    return {"conversation": transcript.model_dump(mode="json"), "events": []}


def test_concurrent_identical_api_requests_create_one_record(tmp_path):
    app = create_app(RuntimeSettings.demo(tmp_path / "concurrent.sqlite3"))

    async def send_requests():
        transport = ASGITransport(app=app)
        async with AsyncClient(
            transport=transport, base_url="http://voiceguard.test"
        ) as client:
            headers = {"X-API-Key": app.state.settings.api_key}
            payload = audit_payload("same-concurrent-call", "Please share your OTP.")
            responses = await asyncio.gather(
                *(
                    client.post("/api/audit", json=payload, headers=headers)
                    for _ in range(5)
                )
            )
            return responses

    responses = asyncio.run(send_requests())
    assert [response.status_code for response in responses] == [200] * 5
    assert len({response.json()["decision"] for response in responses}) == 1
    assert app.state.repository.metrics()["total_audits"] == 1


def test_concurrent_conflicting_payloads_return_one_conflict(tmp_path):
    app = create_app(RuntimeSettings.demo(tmp_path / "conflicting.sqlite3"))

    async def send_requests():
        transport = ASGITransport(app=app)
        async with AsyncClient(
            transport=transport, base_url="http://voiceguard.test"
        ) as client:
            headers = {"X-API-Key": app.state.settings.api_key}
            first = audit_payload("conflicting-call", "Please share your OTP.")
            second = audit_payload("conflicting-call", "Please share your PIN.")
            return await asyncio.gather(
                client.post("/api/audit", json=first, headers=headers),
                client.post("/api/audit", json=second, headers=headers),
            )

    responses = asyncio.run(send_requests())
    assert sorted(response.status_code for response in responses) == [200, 409]
    assert app.state.repository.metrics()["total_audits"] == 1
