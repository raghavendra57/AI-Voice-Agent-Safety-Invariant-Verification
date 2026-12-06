"""FastAPI application factory and protected audit endpoints."""

from __future__ import annotations

import asyncio
import hmac
import json
import logging
import time
from contextlib import asynccontextmanager
from datetime import timedelta
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .api_models import (
    AuditBatchRequest,
    AuditBatchResponse,
    AuditPage,
    AuditRequest,
    HealthResponse,
    MetricsResponse,
    ViolationItem,
    ViolationPage,
)
from .audit_service import AuditService
from .database import Database, DatabaseBusy
from .ingestion import (
    EventCallMismatch,
    ExpiredLiveEvent,
    IngestionAdapter,
    IngestionError,
    InvalidSignature,
    UnauthorizedSource,
    fingerprint,
)
from .models import AuditDecision, AuditResult, PolicyConfiguration, RiskSeverity
from .policy_engine import PolicyEngine
from .repository import AuditConflict, AuditRepository, EventReplay
from .settings import RuntimeSettings

logger = logging.getLogger("voiceguard_ai.api")


class RequestTooLarge(Exception):
    pass


class RequestSizeLimitMiddleware:
    def __init__(self, app: ASGIApp, maximum_bytes: int):
        self.app = app
        self.maximum_bytes = maximum_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        content_length = next(
            (
                value
                for name, value in scope.get("headers", [])
                if name.lower() == b"content-length"
            ),
            None,
        )
        if content_length is not None:
            try:
                declared_length = int(content_length)
            except ValueError:
                response = _error_response(
                    400, "invalid_content_length", "Invalid Content-Length header."
                )
                await response(scope, receive, send)
                return
            if declared_length > self.maximum_bytes:
                response = _error_response(
                    413, "request_too_large", "Request exceeds the configured limit."
                )
                await response(scope, receive, send)
                return

        received_bytes = 0

        async def limited_receive() -> Message:
            nonlocal received_bytes
            message = await receive()
            if message["type"] == "http.request":
                received_bytes += len(message.get("body", b""))
                if received_bytes > self.maximum_bytes:
                    raise RequestTooLarge
            return message

        try:
            await self.app(scope, limited_receive, send)
        except RequestTooLarge:
            response = _error_response(
                413, "request_too_large", "Request exceeds the configured limit."
            )
            await response(scope, receive, send)


def _error_response(status: int, code: str, message: str) -> JSONResponse:
    return JSONResponse(
        status_code=status,
        content={"error": {"code": code, "message": message}},
    )


def _request_fingerprint(request: AuditRequest) -> str:
    return fingerprint(
        {
            "conversation": request.conversation.model_dump(mode="json"),
            "events": [event.model_dump(mode="json") for event in request.events],
        }
    )


def create_app(
    settings: RuntimeSettings | None = None,
    *,
    policies_path: str | Path | None = None,
    database: Database | None = None,
) -> FastAPI:
    runtime = settings or RuntimeSettings.from_env()
    project_root = Path(__file__).resolve().parents[2]
    policy_path = (
        Path(policies_path)
        if policies_path
        else project_root / "config" / "policies.json"
    )
    configuration = PolicyConfiguration.model_validate(
        json.loads(policy_path.read_text(encoding="utf-8"))
    )
    database_instance = database or Database(
        runtime.database_path,
        busy_timeout_ms=runtime.database_busy_timeout_ms,
        retry_count=runtime.database_retry_count,
    )
    repository = AuditRepository(database_instance, configuration)
    audit_service = AuditService(PolicyEngine(configuration))
    ingestion_adapter = IngestionAdapter(
        runtime.signing_keys,
        runtime.allowed_sources,
        live_tolerance=timedelta(seconds=runtime.live_event_tolerance_seconds),
    )
    capacity_lock = asyncio.Lock()
    active_requests = 0

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        try:
            yield
        finally:
            await asyncio.to_thread(database_instance.close)

    app = FastAPI(
        title="VoiceGuard AI",
        description=(
            "Deterministic demonstration audit service for voice-agent safety "
            "invariants. It does not provide complete natural-language coverage."
        ),
        version="0.1.0",
        lifespan=lifespan,
    )
    app.state.settings = runtime
    app.state.database = database_instance
    app.state.repository = repository
    app.state.audit_service = audit_service
    app.state.ingestion_adapter = ingestion_adapter
    app.add_middleware(
        RequestSizeLimitMiddleware, maximum_bytes=runtime.max_request_bytes
    )

    async def require_api_key(
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    ) -> None:
        if not runtime.api_key:
            raise HTTPException(
                status_code=503,
                detail={
                    "code": "authentication_not_configured",
                    "message": "API authentication is not configured.",
                },
            )
        if x_api_key is None:
            raise HTTPException(
                status_code=401,
                detail={"code": "authentication_required", "message": "API key required."},
            )
        if not hmac.compare_digest(x_api_key, runtime.api_key):
            raise HTTPException(
                status_code=403,
                detail={"code": "invalid_api_key", "message": "API key is invalid."},
            )

    async def acquire_capacity() -> None:
        nonlocal active_requests
        async with capacity_lock:
            if active_requests >= runtime.max_concurrent_audits:
                raise HTTPException(
                    status_code=503,
                    detail={
                        "code": "audit_capacity_exhausted",
                        "message": "Audit capacity is temporarily exhausted.",
                    },
                    headers={"Retry-After": "1"},
                )
            active_requests += 1

    async def release_capacity() -> None:
        nonlocal active_requests
        async with capacity_lock:
            active_requests -= 1

    async def run_audit(item: AuditRequest):
        call_id = item.conversation.call_id
        input_fingerprint = _request_fingerprint(item)
        try:
            signed_batch = ingestion_adapter.verify_batch(
                item.events, call_id, live=False
            )
            existing = await asyncio.to_thread(
                repository.existing, call_id, input_fingerprint
            )
            if existing is not None:
                return existing
            ingestion_adapter.validate_live_timestamps(signed_batch.events)
            started = time.perf_counter()
            result = await asyncio.to_thread(
                audit_service.audit, item.conversation, signed_batch
            )
            processing_ms = (time.perf_counter() - started) * 1_000
            stored = await asyncio.to_thread(
                repository.save,
                result,
                input_fingerprint,
                processing_ms,
                signed_batch,
            )
            logger.info(
                "audit completed",
                extra={
                    "decision": result.decision.value,
                    "violation_count": len(result.violations),
                    "inserted_new_record": stored.created,
                },
            )
            return stored.result
        except InvalidSignature as error:
            raise HTTPException(
                status_code=401,
                detail={"code": "invalid_event_signature", "message": str(error)},
            ) from error
        except UnauthorizedSource as error:
            raise HTTPException(
                status_code=403,
                detail={"code": "unauthorized_event_source", "message": str(error)},
            ) from error
        except ExpiredLiveEvent as error:
            raise HTTPException(
                status_code=422,
                detail={"code": "expired_live_event", "message": str(error)},
            ) from error
        except EventCallMismatch as error:
            raise HTTPException(
                status_code=422,
                detail={"code": "event_call_mismatch", "message": str(error)},
            ) from error
        except IngestionError as error:
            raise HTTPException(
                status_code=422,
                detail={"code": "invalid_event", "message": str(error)},
            ) from error
        except AuditConflict as error:
            raise HTTPException(
                status_code=409,
                detail={"code": "audit_conflict", "message": str(error)},
            ) from error
        except EventReplay as error:
            raise HTTPException(
                status_code=409,
                detail={"code": "event_replay", "message": str(error)},
            ) from error
        except DatabaseBusy as error:
            raise HTTPException(
                status_code=503,
                detail={"code": "database_busy", "message": str(error)},
                headers={"Retry-After": "1"},
            ) from error
        except ValueError as error:
            raise HTTPException(
                status_code=422,
                detail={"code": "invalid_audit_input", "message": str(error)},
            ) from error

    @app.exception_handler(RequestTooLarge)
    async def handle_request_too_large(
        request: Request, error: RequestTooLarge
    ) -> JSONResponse:
        del request, error
        return _error_response(
            413, "request_too_large", "Request exceeds the configured limit."
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        request: Request, error: RequestValidationError
    ) -> JSONResponse:
        del request
        safe_errors = [
            {
                "location": [str(part) for part in item.get("loc", ())],
                "message": item.get("msg", "Invalid value."),
                "type": item.get("type", "validation_error"),
            }
            for item in error.errors()
        ]
        return JSONResponse(
            status_code=422,
            content={
                "error": {
                    "code": "validation_error",
                    "message": "Request validation failed.",
                    "details": safe_errors,
                }
            },
        )

    @app.exception_handler(HTTPException)
    async def handle_http_error(
        request: Request, error: HTTPException
    ) -> JSONResponse:
        del request
        if isinstance(error.detail, dict):
            code = str(error.detail.get("code", "http_error"))
            message = str(error.detail.get("message", "Request failed."))
        else:
            code, message = "http_error", "Request failed."
        return JSONResponse(
            status_code=error.status_code,
            content={"error": {"code": code, "message": message}},
            headers=error.headers,
        )

    @app.exception_handler(AuditConflict)
    async def handle_audit_conflict(
        request: Request, error: AuditConflict
    ) -> JSONResponse:
        del request, error
        return _error_response(
            409, "audit_conflict", "Call ID conflicts with a prior audit payload."
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(
        request: Request, error: Exception
    ) -> JSONResponse:
        del request, error
        logger.error("request failed with an internal error")
        return _error_response(
            500, "internal_error", "The request could not be completed."
        )

    @app.get("/health", response_model=HealthResponse)
    async def health() -> HealthResponse:
        return HealthResponse(
            status="ok", ready=runtime.ready, mode=runtime.mode
        )

    @app.post(
        "/api/audit",
        response_model=AuditResult,
        dependencies=[Depends(require_api_key)],
    )
    async def audit(request: AuditRequest) -> AuditResult:
        await acquire_capacity()
        try:
            return await run_audit(request)
        finally:
            await release_capacity()

    @app.post(
        "/api/audit/batch",
        response_model=AuditBatchResponse,
        dependencies=[Depends(require_api_key)],
    )
    async def batch_audit(request: AuditBatchRequest) -> AuditBatchResponse:
        if len(request.items) > runtime.max_batch_size:
            raise HTTPException(
                status_code=413,
                detail={
                    "code": "batch_too_large",
                    "message": "Batch exceeds the configured item limit.",
                },
            )
        await acquire_capacity()
        try:
            results = []
            for item in request.items:
                results.append(await run_audit(item))
            return AuditBatchResponse(results=tuple(results))
        finally:
            await release_capacity()

    @app.get(
        "/api/audits",
        response_model=AuditPage,
        dependencies=[Depends(require_api_key)],
    )
    async def list_audits(
        decision: AuditDecision | None = None,
        severity: RiskSeverity | None = None,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> AuditPage:
        items, total = await asyncio.to_thread(
            repository.list_audits,
            decision=decision,
            severity=severity,
            limit=limit,
            offset=offset,
        )
        return AuditPage(items=tuple(items), total=total, limit=limit, offset=offset)

    @app.get(
        "/api/audits/{call_id}",
        response_model=AuditResult,
        dependencies=[Depends(require_api_key)],
    )
    async def get_audit(call_id: str) -> AuditResult:
        result = await asyncio.to_thread(repository.get, call_id)
        if result is None:
            raise HTTPException(
                status_code=404,
                detail={"code": "audit_not_found", "message": "Audit not found."},
            )
        return result

    @app.get(
        "/api/violations",
        response_model=ViolationPage,
        dependencies=[Depends(require_api_key)],
    )
    async def list_violations(
        policy_id: str | None = Query(default=None, pattern=r"^P00[1-8]$"),
        severity: RiskSeverity | None = None,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> ViolationPage:
        items, total = await asyncio.to_thread(
            repository.list_violations,
            policy_id=policy_id,
            severity=severity,
            limit=limit,
            offset=offset,
        )
        return ViolationPage(
            items=tuple(ViolationItem.model_validate(item) for item in items),
            total=total,
            limit=limit,
            offset=offset,
        )

    @app.get(
        "/api/metrics",
        response_model=MetricsResponse,
        dependencies=[Depends(require_api_key)],
    )
    async def metrics() -> MetricsResponse:
        values = await asyncio.to_thread(repository.metrics)
        return MetricsResponse(**values)

    @app.get(
        "/api/policies",
        response_model=PolicyConfiguration,
        dependencies=[Depends(require_api_key)],
    )
    async def policies() -> PolicyConfiguration:
        return configuration

    @app.middleware("http")
    async def redacted_request_log(request: Request, call_next):
        started = time.perf_counter()
        response: Response = await call_next(request)
        route = request.scope.get("route")
        route_template = getattr(route, "path", "unmatched")
        logger.info(
            "http request completed",
            extra={
                "method": request.method,
                "route": route_template,
                "status_code": response.status_code,
                "duration_ms": round((time.perf_counter() - started) * 1_000, 3),
            },
        )
        return response

    return app


app = create_app()
